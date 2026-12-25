-- ============================================================
-- Papercraft · Supabase Schema (v2)
-- Responsibilities:
--   1. Accounts & Profiles (supports NetID + admin role)
--   2. Wish Pool (wishes + wish_votes, real persistence)
--   3. WeChat Moments-style Message Board (posts / likes / comments)
-- Note: PDF downloads go directly from GitHub Releases / ghfast.top.
-- Run this once in Supabase Dashboard -> SQL Editor.
-- ============================================================

-- 1) Profiles (supports NetID, role, square avatar color)
create table if not exists public.profiles (
  id uuid primary key references auth.users (id) on delete cascade,
  net_id text unique,
  email text,
  display_name text not null check (char_length(display_name) between 1 and 32),
  role text not null default 'user' check (role in ('user', 'admin')),
  avatar_color text not null default '#141413',
  created_at timestamptz not null default now()
);

-- Safe column adds if upgrading from v1
alter table public.profiles add column if not exists net_id text unique;
alter table public.profiles add column if not exists email text;
alter table public.profiles add column if not exists role text not null default 'user';

alter table public.profiles enable row level security;

-- Helper: check if current authenticated user is admin
create or replace function public.is_admin()
returns boolean
language sql
security definer
stable
set search_path = public
as $$
  select exists (
    select 1 from public.profiles
    where id = auth.uid() and role = 'admin'
  );
$$;

-- Helper: get current user's role without triggering RLS recursion
create or replace function public.current_user_role()
returns text
language sql
security definer
stable
set search_path = public
as $$
  select role from public.profiles where id = auth.uid() limit 1;
$$;

-- Case-insensitive unique NetID index
create unique index if not exists idx_profiles_net_id_lower
  on public.profiles (lower(net_id))
  where net_id is not null;

drop policy if exists "profiles_select_all" on public.profiles;
drop policy if exists "profiles_select_own_or_admin" on public.profiles;
create policy "profiles_select_own_or_admin" on public.profiles
  for select using (auth.uid() = id or public.is_admin());

drop policy if exists "profiles_insert_own" on public.profiles;
create policy "profiles_insert_own" on public.profiles
  for insert with check (auth.uid() = id and role = 'user');

drop policy if exists "profiles_update_own_or_admin" on public.profiles;
create policy "profiles_update_own_or_admin" on public.profiles
  for update using (auth.uid() = id or public.is_admin())
  with check (
    public.is_admin()
    or (auth.uid() = id and role = coalesce(public.current_user_role(), 'user'))
  );

drop policy if exists "profiles_delete_admin" on public.profiles;
create policy "profiles_delete_admin" on public.profiles
  for delete using (public.is_admin());

-- Auto-create profile row on signup
create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
begin
  insert into public.profiles (id, net_id, email, display_name, role, avatar_color)
  values (
    new.id,
    nullif(trim(new.raw_user_meta_data->>'net_id'), ''),
    new.email,
    coalesce(nullif(trim(new.raw_user_meta_data->>'display_name'), ''), split_part(new.email, '@', 1)),
    'user',
    coalesce(nullif(trim(new.raw_user_meta_data->>'avatar_color'), ''), '#141413')
  )
  on conflict (id) do update
    set email = excluded.email;
  return new;
end;
$$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
  after insert on auth.users
  for each row execute procedure public.handle_new_user();

-- Resolve NetID -> email safely for login screen (does not expose full user list)
create or replace function public.resolve_login_email(p_identifier text)
returns text
language sql
security definer
stable
set search_path = public
as $$
  select email from public.profiles
  where lower(net_id) = lower(trim(p_identifier))
  limit 1;
$$;
grant execute on function public.resolve_login_email(text) to anon, authenticated;

-- 2) Wish Pool (real wishes & real persistent votes)
create table if not exists public.wishes (
  id uuid primary key default gen_random_uuid(),
  user_id uuid references auth.users (id) on delete set null,
  author_name text not null default '匿名飞友',
  aircraft text not null check (char_length(aircraft) between 1 and 80),
  livery text not null check (char_length(livery) between 1 and 120),
  note text check (note is null or char_length(note) <= 500),
  status text not null default '待评估' check (status in ('待评估', '排期中', '已发布')),
  votes_count integer not null default 0,
  created_at timestamptz not null default now()
);

alter table public.wishes enable row level security;

drop policy if exists "wishes_select_all" on public.wishes;
create policy "wishes_select_all" on public.wishes
  for select using (true);

drop policy if exists "wishes_insert_auth" on public.wishes;
create policy "wishes_insert_auth" on public.wishes
  for insert with check (auth.uid() = user_id);

drop policy if exists "wishes_update_admin" on public.wishes;
create policy "wishes_update_admin" on public.wishes
  for update using (public.is_admin());

drop policy if exists "wishes_delete_own_or_admin" on public.wishes;
create policy "wishes_delete_own_or_admin" on public.wishes
  for delete using (auth.uid() = user_id or public.is_admin());

create table if not exists public.wish_votes (
  wish_id uuid not null references public.wishes (id) on delete cascade,
  user_id uuid not null references auth.users (id) on delete cascade,
  created_at timestamptz not null default now(),
  primary key (wish_id, user_id)
);

alter table public.wish_votes enable row level security;

drop policy if exists "wish_votes_select_all" on public.wish_votes;
create policy "wish_votes_select_all" on public.wish_votes
  for select using (true);

drop policy if exists "wish_votes_insert_own" on public.wish_votes;
create policy "wish_votes_insert_own" on public.wish_votes
  for insert with check (auth.uid() = user_id);

drop policy if exists "wish_votes_delete_own" on public.wish_votes;
create policy "wish_votes_delete_own" on public.wish_votes
  for delete using (auth.uid() = user_id or public.is_admin());

-- Atomic toggle vote RPC
create or replace function public.toggle_wish_vote(p_wish_id uuid)
returns table(voted boolean, votes_count integer)
language plpgsql
security definer
set search_path = public
as $$
declare
  v_uid uuid := auth.uid();
  v_exists boolean;
  v_new integer;
begin
  if v_uid is null then
    raise exception '请先登录后助力';
  end if;

  select exists(
    select 1 from public.wish_votes where wish_id = p_wish_id and user_id = v_uid
  ) into v_exists;

  if v_exists then
    delete from public.wish_votes where wish_id = p_wish_id and user_id = v_uid;
    update public.wishes set votes_count = greatest(0, public.wishes.votes_count - 1)
    where id = p_wish_id returning public.wishes.votes_count into v_new;
    return query select false, v_new;
  else
    insert into public.wish_votes (wish_id, user_id) values (p_wish_id, v_uid);
    update public.wishes set votes_count = public.wishes.votes_count + 1
    where id = p_wish_id returning public.wishes.votes_count into v_new;
    return query select true, v_new;
  end if;
end;
$$;
grant execute on function public.toggle_wish_vote(uuid) to authenticated;

-- 3) WeChat Moments-style Message Board
create table if not exists public.moments_posts (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users (id) on delete cascade,
  author_name text not null,
  avatar_color text not null default '#141413',
  content text not null check (char_length(content) between 1 and 800),
  model_id text,
  created_at timestamptz not null default now()
);

alter table public.moments_posts enable row level security;

drop policy if exists "posts_select_all" on public.moments_posts;
create policy "posts_select_all" on public.moments_posts for select using (true);

drop policy if exists "posts_insert_auth" on public.moments_posts;
create policy "posts_insert_auth" on public.moments_posts for insert with check (auth.uid() = user_id);

drop policy if exists "posts_delete_own_or_admin" on public.moments_posts;
create policy "posts_delete_own_or_admin" on public.moments_posts
  for delete using (auth.uid() = user_id or public.is_admin());

create table if not exists public.moments_likes (
  post_id uuid not null references public.moments_posts (id) on delete cascade,
  user_id uuid not null references auth.users (id) on delete cascade,
  author_name text not null,
  created_at timestamptz not null default now(),
  primary key (post_id, user_id)
);

alter table public.moments_likes enable row level security;

drop policy if exists "likes_select_all" on public.moments_likes;
create policy "likes_select_all" on public.moments_likes for select using (true);

drop policy if exists "likes_insert_auth" on public.moments_likes;
create policy "likes_insert_auth" on public.moments_likes for insert with check (auth.uid() = user_id);

drop policy if exists "likes_delete_own_or_admin" on public.moments_likes;
create policy "likes_delete_own_or_admin" on public.moments_likes
  for delete using (auth.uid() = user_id or public.is_admin());

create table if not exists public.moments_comments (
  id uuid primary key default gen_random_uuid(),
  post_id uuid not null references public.moments_posts (id) on delete cascade,
  user_id uuid not null references auth.users (id) on delete cascade,
  author_name text not null,
  reply_to_name text,
  content text not null check (char_length(content) between 1 and 400),
  created_at timestamptz not null default now()
);

alter table public.moments_comments enable row level security;

drop policy if exists "comments_select_all" on public.moments_comments;
create policy "comments_select_all" on public.moments_comments for select using (true);

drop policy if exists "comments_insert_auth" on public.moments_comments;
create policy "comments_insert_auth" on public.moments_comments for insert with check (auth.uid() = user_id);

drop policy if exists "comments_delete_own_or_admin" on public.moments_comments;
create policy "comments_delete_own_or_admin" on public.moments_comments
  for delete using (auth.uid() = user_id or public.is_admin());

create index if not exists idx_wishes_votes on public.wishes (votes_count desc, created_at desc);
create index if not exists idx_moments_posts_created on public.moments_posts (created_at desc);
create index if not exists idx_moments_comments_post on public.moments_comments (post_id, created_at asc);

-- Explicit least-privilege grants (keeps profiles emails inaccessible to anon)
grant usage on schema public to anon, authenticated;
grant select on public.wishes, public.wish_votes, public.moments_posts, public.moments_likes, public.moments_comments to anon, authenticated;
grant insert, update, delete on public.wishes, public.wish_votes, public.moments_posts, public.moments_likes, public.moments_comments to authenticated;
grant select, insert, update, delete on public.profiles to authenticated;
grant execute on function public.resolve_login_email(text) to anon, authenticated;
grant execute on function public.toggle_wish_vote(uuid) to authenticated;
grant execute on function public.is_admin() to authenticated;
grant execute on function public.current_user_role() to authenticated;

-- 4) Admin account promotion (run AFTER creating your admin user in Authentication -> Users)
--    Set your chosen password securely inside Supabase Dashboard -> Authentication -> Users -> Add user.
--    Then run:
--    update public.profiles
--      set net_id = '<YOUR_ADMIN_NET_ID>',
--          display_name = '谁说这豆老啊',
--          role = 'admin'
--    where lower(email) = lower('<YOUR_ADMIN_EMAIL>');


-- Profile metadata columns (2026-12-24)
alter table public.profiles
  add column if not exists bio text,
  add column if not exists signup_ip text,
  add column if not exists last_ip text,
  add column if not exists ip_region text,
  add column if not exists last_device text,
  add column if not exists last_login_at timestamptz;

-- Admin full edit policies & service_role grant (2026-12-24)
grant select, insert, update, delete on all tables in schema public to service_role;

drop policy if exists posts_update_admin on public.moments_posts;
create policy posts_update_admin on public.moments_posts
  for update to authenticated using (is_admin()) with check (is_admin());

drop policy if exists comments_update_admin on public.moments_comments;
create policy comments_update_admin on public.moments_comments
  for update to authenticated using (is_admin()) with check (is_admin());

-- Chat & Friendships schema (2026-12-24) — Realtime enabled
-- See friendships, chat_messages, are_friends, search_public_users, get_public_profiles in Supabase.

-- ============================================================
-- Login / Auth logs & Download logs (admin read/delete only)
-- ============================================================
create table if not exists public.login_logs (
  id uuid primary key default gen_random_uuid(),
  user_id uuid references auth.users(id) on delete set null,
  net_id text,
  display_name text,
  email text,
  event_type text not null default 'login' check (event_type in ('login','signup','otp_login','password_reset','logout')),
  ip text,
  region text,
  device text,
  user_agent text,
  host text,
  created_at timestamptz not null default now()
);
create index if not exists idx_login_logs_created_at on public.login_logs (created_at desc);
create index if not exists idx_login_logs_user_id on public.login_logs (user_id);
alter table public.login_logs enable row level security;
drop policy if exists "login_logs_insert_self" on public.login_logs;
create policy "login_logs_insert_self" on public.login_logs for insert to authenticated with check (auth.uid() = user_id);
drop policy if exists "login_logs_select_admin" on public.login_logs;
create policy "login_logs_select_admin" on public.login_logs for select to authenticated using (public.is_admin());
drop policy if exists "login_logs_delete_admin" on public.login_logs;
create policy "login_logs_delete_admin" on public.login_logs for delete to authenticated using (public.is_admin());

create table if not exists public.download_logs (
  id uuid primary key default gen_random_uuid(),
  user_id uuid references auth.users(id) on delete set null,
  net_id text,
  display_name text not null default '游客',
  email text,
  model_id text not null,
  model_name text,
  file_name text,
  channel text not null default '国内高速下载',
  download_url text,
  ip text,
  region text,
  device text,
  host text,
  created_at timestamptz not null default now()
);
create index if not exists idx_download_logs_created_at on public.download_logs (created_at desc);
create index if not exists idx_download_logs_model_id on public.download_logs (model_id);
create index if not exists idx_download_logs_user_id on public.download_logs (user_id);
alter table public.download_logs enable row level security;
drop policy if exists "download_logs_insert_anon" on public.download_logs;
create policy "download_logs_insert_anon" on public.download_logs for insert to anon with check (user_id is null);
drop policy if exists "download_logs_insert_auth" on public.download_logs;
create policy "download_logs_insert_auth" on public.download_logs for insert to authenticated with check (auth.uid() = user_id);
drop policy if exists "download_logs_select_admin" on public.download_logs;
create policy "download_logs_select_admin" on public.download_logs for select to authenticated using (public.is_admin());
drop policy if exists "download_logs_delete_admin" on public.download_logs;
create policy "download_logs_delete_admin" on public.download_logs for delete to authenticated using (public.is_admin());

grant insert, select, delete on public.login_logs to authenticated;
grant insert on public.download_logs to anon, authenticated;
grant select, delete on public.download_logs to authenticated;

-- ============================================================
-- User Sessions (1-hour hard expiry, 30-min idle auto-logout)
-- ============================================================
create table if not exists public.user_sessions (
  session_id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  net_id text,
  display_name text,
  email text,
  ip text,
  region text,
  device text,
  user_agent text,
  host text,
  status text not null default 'active' check (status in ('active','expired','idle_logout','manual_logout','revoked')),
  created_at timestamptz not null default now(),
  last_active_at timestamptz not null default now(),
  expires_at timestamptz not null default (now() + interval '1 hour'),
  ended_at timestamptz
);
create index if not exists idx_user_sessions_user_id on public.user_sessions (user_id);
create index if not exists idx_user_sessions_status on public.user_sessions (status, expires_at desc);
create index if not exists idx_user_sessions_created on public.user_sessions (created_at desc);
alter table public.user_sessions enable row level security;
drop policy if exists "user_sessions_insert_self" on public.user_sessions;
create policy "user_sessions_insert_self" on public.user_sessions for insert to authenticated with check (auth.uid() = user_id);
drop policy if exists "user_sessions_select_self_or_admin" on public.user_sessions;
create policy "user_sessions_select_self_or_admin" on public.user_sessions for select to authenticated using (auth.uid() = user_id or public.is_admin());
drop policy if exists "user_sessions_update_self_or_admin" on public.user_sessions;
create policy "user_sessions_update_self_or_admin" on public.user_sessions for update to authenticated using (auth.uid() = user_id or public.is_admin()) with check (auth.uid() = user_id or public.is_admin());
drop policy if exists "user_sessions_delete_admin" on public.user_sessions;
create policy "user_sessions_delete_admin" on public.user_sessions for delete to authenticated using (public.is_admin());
grant select, insert, update, delete on public.user_sessions to authenticated;

-- ============================================================
-- Profile Upgrade: Custom Avatar, Quota Limits, Email OTP Gate, Audit Logs
-- ============================================================

-- 1) Add avatar_url to profiles
alter table public.profiles add column if not exists avatar_url text;

-- 2) Public avatars storage bucket (2MB max, image MIME types only)
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('avatars', 'avatars', true, 2097152, array['image/jpeg','image/png','image/webp','image/gif'])
on conflict (id) do update
  set public = true,
      file_size_limit = 2097152,
      allowed_mime_types = array['image/jpeg','image/png','image/webp','image/gif'];

drop policy if exists "avatars_public_read" on storage.objects;
create policy "avatars_public_read" on storage.objects
  for select using (bucket_id = 'avatars');

drop policy if exists "avatars_user_insert" on storage.objects;
create policy "avatars_user_insert" on storage.objects
  for insert to authenticated
  with check (
    bucket_id = 'avatars'
    and ((storage.foldername(name))[1] = auth.uid()::text or public.is_admin())
  );

drop policy if exists "avatars_user_update" on storage.objects;
create policy "avatars_user_update" on storage.objects
  for update to authenticated
  using (
    bucket_id = 'avatars'
    and ((storage.foldername(name))[1] = auth.uid()::text or public.is_admin())
  )
  with check (
    bucket_id = 'avatars'
    and ((storage.foldername(name))[1] = auth.uid()::text or public.is_admin())
  );

drop policy if exists "avatars_user_delete" on storage.objects;
create policy "avatars_user_delete" on storage.objects
  for delete to authenticated
  using (
    bucket_id = 'avatars'
    and ((storage.foldername(name))[1] = auth.uid()::text or public.is_admin())
  );

-- 3) Profile change audit log table (user reads own, admin reads/inserts/deletes all)
create table if not exists public.profile_change_logs (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  net_id text,
  display_name text,
  email text,
  field_name text not null check (field_name in ('display_name','net_id','avatar','password','bio')),
  old_value text,
  new_value text,
  verified_by text not null default 'session' check (verified_by in ('session','email_otp','admin')),
  ip text,
  region text,
  device text,
  created_at timestamptz not null default now()
);
create index if not exists idx_pcl_user_field_created on public.profile_change_logs (user_id, field_name, created_at desc);
create index if not exists idx_pcl_created on public.profile_change_logs (created_at desc);

alter table public.profile_change_logs enable row level security;
drop policy if exists "pcl_select_own_or_admin" on public.profile_change_logs;
create policy "pcl_select_own_or_admin" on public.profile_change_logs
  for select to authenticated using (auth.uid() = user_id or public.is_admin());
drop policy if exists "pcl_insert_admin" on public.profile_change_logs;
create policy "pcl_insert_admin" on public.profile_change_logs
  for insert to authenticated with check (public.is_admin());
drop policy if exists "pcl_delete_admin" on public.profile_change_logs;
create policy "pcl_delete_admin" on public.profile_change_logs
  for delete to authenticated using (public.is_admin());

revoke all on public.profile_change_logs from anon;
grant select, insert, delete on public.profile_change_logs to authenticated;

-- 4) Guard direct REST updates to display_name and net_id
create or replace function public.guard_profile_sensitive_updates()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
begin
  if current_setting('app.bypass_profile_guard', true) = '1'
     or auth.uid() is null
     or coalesce(auth.role(), '') = 'service_role'
     or public.is_admin() then
    return new;
  end if;

  if new.display_name is distinct from old.display_name then
    raise exception '修改昵称请通过站内更改功能（7 天内最多 3 次）';
  end if;
  if new.net_id is distinct from old.net_id then
    raise exception '修改 NetID 属于重要信息，请通过邮箱验证码流程修改（每年最多 1 次）';
  end if;
  return new;
end;
$$;

drop trigger if exists trg_guard_profile_sensitive_updates on public.profiles;
create trigger trg_guard_profile_sensitive_updates
  before update on public.profiles
  for each row execute function public.guard_profile_sensitive_updates();

-- 5) Helper: check recent email OTP / recovery verification in JWT amr claim
create or replace function public.has_recent_email_otp(p_window_minutes integer default 15)
returns boolean
language plpgsql
stable
security definer
set search_path = public
as $$
declare
  v_amr jsonb;
  v_item jsonb;
  v_method text;
  v_ts numeric;
  v_cutoff numeric;
begin
  v_amr := coalesce(auth.jwt()->'amr', '[]'::jsonb);
  v_cutoff := extract(epoch from (now() - make_interval(mins => p_window_minutes)));
  if jsonb_typeof(v_amr) <> 'array' then
    return false;
  end if;
  for v_item in select jsonb_array_elements(v_amr)
  loop
    v_method := coalesce(v_item->>'method', '');
    begin
      v_ts := (v_item->>'timestamp')::numeric;
    exception when others then
      v_ts := 0;
    end;
    if v_method in ('otp', 'recovery', 'magiclink') and v_ts >= v_cutoff then
      return true;
    end if;
  end loop;
  return false;
end;
$$;

-- 6) RPC: Get current user's modification quotas
create or replace function public.get_my_profile_quotas()
returns jsonb
language plpgsql
stable
security definer
set search_path = public
as $$
declare
  v_uid uuid := auth.uid();
  v_name_cnt integer := 0;
  v_name_min timestamptz;
  v_net_cnt integer := 0;
  v_net_min timestamptz;
begin
  if v_uid is null then
    raise exception '请先登录';
  end if;

  select count(*), min(created_at)
    into v_name_cnt, v_name_min
  from public.profile_change_logs
  where user_id = v_uid
    and field_name = 'display_name'
    and verified_by <> 'admin'
    and created_at >= now() - interval '7 days';

  select count(*), min(created_at)
    into v_net_cnt, v_net_min
  from public.profile_change_logs
  where user_id = v_uid
    and field_name = 'net_id'
    and verified_by <> 'admin'
    and created_at >= now() - interval '365 days';

  return jsonb_build_object(
    'name_used_7d', v_name_cnt,
    'name_limit', 3,
    'name_remaining', greatest(0, 3 - v_name_cnt),
    'name_next_at', case when v_name_cnt >= 3 and v_name_min is not null then v_name_min + interval '7 days' else null end,
    'netid_used_365d', v_net_cnt,
    'netid_limit', 1,
    'netid_remaining', greatest(0, 1 - v_net_cnt),
    'netid_next_at', case when v_net_cnt >= 1 and v_net_min is not null then v_net_min + interval '365 days' else null end
  );
end;
$$;
grant execute on function public.get_my_profile_quotas() to authenticated;

-- 7) RPC: Change display_name (max 3 per rolling 7 days)
create or replace function public.change_my_display_name(
  p_new_name text,
  p_ip text default null,
  p_region text default null,
  p_device text default null
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_uid uuid := auth.uid();
  v_clean text := trim(coalesce(p_new_name, ''));
  v_prof public.profiles%rowtype;
  v_old text;
  v_cnt integer := 0;
  v_min timestamptz;
begin
  if v_uid is null then raise exception '请先登录'; end if;
  if char_length(v_clean) < 1 or char_length(v_clean) > 32 then
    raise exception '昵称长度需在 1 到 32 个字符之间';
  end if;

  select * into v_prof from public.profiles where id = v_uid for update;
  if not found then raise exception '账号资料不存在'; end if;
  v_old := v_prof.display_name;
  if v_clean = v_old then
    raise exception '新昵称与当前昵称相同';
  end if;

  select count(*), min(created_at)
    into v_cnt, v_min
  from public.profile_change_logs
  where user_id = v_uid
    and field_name = 'display_name'
    and verified_by <> 'admin'
    and created_at >= now() - interval '7 days';

  if v_cnt >= 3 then
    raise exception '昵称 7 天内最多修改 3 次，下次可修改时间为 %', to_char((v_min + interval '7 days') at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI');
  end if;

  perform set_config('app.bypass_profile_guard', '1', true);
  update public.profiles set display_name = v_clean where id = v_uid returning * into v_prof;

  insert into public.profile_change_logs (user_id, net_id, display_name, email, field_name, old_value, new_value, verified_by, ip, region, device)
  values (v_uid, v_prof.net_id, v_prof.display_name, v_prof.email, 'display_name', v_old, v_clean, 'session',
          nullif(trim(coalesce(p_ip,'')),''), nullif(trim(coalesce(p_region,'')),''), nullif(trim(coalesce(p_device,'')),''));

  return jsonb_build_object('profile', to_jsonb(v_prof), 'quotas', public.get_my_profile_quotas());
end;
$$;
grant execute on function public.change_my_display_name(text, text, text, text) to authenticated;

-- 8) RPC: Change NetID (max 1 per rolling 365 days + requires recent email OTP verification)
create or replace function public.change_my_net_id(
  p_new_net_id text,
  p_ip text default null,
  p_region text default null,
  p_device text default null
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_uid uuid := auth.uid();
  v_clean text := trim(coalesce(p_new_net_id, ''));
  v_prof public.profiles%rowtype;
  v_old text;
  v_cnt integer := 0;
  v_min timestamptz;
begin
  if v_uid is null then raise exception '请先登录'; end if;
  if not public.has_recent_email_otp(15) then
    raise exception '请先完成 6 位邮箱验证码验证后再修改 NetID';
  end if;
  if v_clean !~ '^[A-Za-z0-9_.-]{3,32}$' then
    raise exception 'NetID 需为 3–32 位字母、数字、下划线、点或短横线';
  end if;

  select * into v_prof from public.profiles where id = v_uid for update;
  if not found then raise exception '账号资料不存在'; end if;
  v_old := v_prof.net_id;
  if lower(coalesce(v_old, '')) = lower(v_clean) then
    raise exception '新 NetID 与当前 NetID 相同';
  end if;

  if exists (select 1 from public.profiles where lower(net_id) = lower(v_clean) and id <> v_uid) then
    raise exception '该 NetID 已被其他飞友占用，请换一个';
  end if;

  select count(*), min(created_at)
    into v_cnt, v_min
  from public.profile_change_logs
  where user_id = v_uid
    and field_name = 'net_id'
    and verified_by <> 'admin'
    and created_at >= now() - interval '365 days';

  if v_cnt >= 1 then
    raise exception 'NetID 每年仅可修改 1 次，下次可修改时间为 %', to_char((v_min + interval '365 days') at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI');
  end if;

  perform set_config('app.bypass_profile_guard', '1', true);
  update public.profiles set net_id = v_clean where id = v_uid returning * into v_prof;

  insert into public.profile_change_logs (user_id, net_id, display_name, email, field_name, old_value, new_value, verified_by, ip, region, device)
  values (v_uid, v_prof.net_id, v_prof.display_name, v_prof.email, 'net_id', coalesce(v_old, '未设置'), v_clean, 'email_otp',
          nullif(trim(coalesce(p_ip,'')),''), nullif(trim(coalesce(p_region,'')),''), nullif(trim(coalesce(p_device,'')),''));

  return jsonb_build_object('profile', to_jsonb(v_prof), 'quotas', public.get_my_profile_quotas());
end;
$$;
grant execute on function public.change_my_net_id(text, text, text, text) to authenticated;

-- 9) RPC: Change avatar (photo URL or color swatch)
create or replace function public.change_my_avatar(
  p_avatar_url text default null,
  p_avatar_color text default null,
  p_clear_photo boolean default false,
  p_ip text default null,
  p_region text default null,
  p_device text default null
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_uid uuid := auth.uid();
  v_prof public.profiles%rowtype;
  v_old_url text;
  v_old_col text;
  v_new_url text;
  v_new_col text;
  v_old_desc text;
  v_new_desc text;
begin
  if v_uid is null then raise exception '请先登录'; end if;
  select * into v_prof from public.profiles where id = v_uid for update;
  if not found then raise exception '账号资料不存在'; end if;
  v_old_url := v_prof.avatar_url;
  v_old_col := v_prof.avatar_color;

  if p_clear_photo then
    v_new_url := null;
  elsif p_avatar_url is not null and trim(p_avatar_url) <> '' then
    if trim(p_avatar_url) !~ '^https://aowkvmqryipbaqrwagmf\.supabase\.co/storage/v1/object/public/avatars/' then
      raise exception '头像地址不合法，请通过站内上传头像';
    end if;
    if position('/avatars/' || v_uid::text || '/' in trim(p_avatar_url)) = 0 then
      raise exception '无权使用其他用户的头像路径';
    end if;
    v_new_url := trim(p_avatar_url);
  else
    v_new_url := v_old_url;
  end if;

  if p_avatar_color is not null and trim(p_avatar_color) ~ '^#[0-9A-Fa-f]{6}$' then
    v_new_col := trim(p_avatar_color);
  else
    v_new_col := v_old_col;
  end if;

  if v_new_url is not distinct from v_old_url and v_new_col is not distinct from v_old_col then
    return jsonb_build_object('profile', to_jsonb(v_prof));
  end if;

  perform set_config('app.bypass_profile_guard', '1', true);
  update public.profiles set avatar_url = v_new_url, avatar_color = v_new_col where id = v_uid returning * into v_prof;

  v_old_desc := case when v_old_url is not null then '自定义图片头像' else '纯色头像 ' || coalesce(v_old_col, '#141413') end;
  v_new_desc := case when v_new_url is not null then '自定义图片头像' else '纯色头像 ' || coalesce(v_new_col, '#141413') end;

  insert into public.profile_change_logs (user_id, net_id, display_name, email, field_name, old_value, new_value, verified_by, ip, region, device)
  values (v_uid, v_prof.net_id, v_prof.display_name, v_prof.email, 'avatar', v_old_desc, v_new_desc, 'session',
          nullif(trim(coalesce(p_ip,'')),''), nullif(trim(coalesce(p_region,'')),''), nullif(trim(coalesce(p_device,'')),''));

  return jsonb_build_object('profile', to_jsonb(v_prof));
end;
$$;
grant execute on function public.change_my_avatar(text, text, boolean, text, text, text) to authenticated;

-- 10) RPC: Change bio
create or replace function public.change_my_bio(
  p_bio text default null,
  p_ip text default null,
  p_region text default null,
  p_device text default null
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_uid uuid := auth.uid();
  v_clean text := nullif(trim(coalesce(p_bio, '')), '');
  v_prof public.profiles%rowtype;
  v_old text;
begin
  if v_uid is null then raise exception '请先登录'; end if;
  if v_clean is not null and char_length(v_clean) > 160 then
    raise exception '个性签名最多 160 个字符';
  end if;
  select * into v_prof from public.profiles where id = v_uid for update;
  if not found then raise exception '账号资料不存在'; end if;
  v_old := v_prof.bio;
  if v_old is not distinct from v_clean then
    return jsonb_build_object('profile', to_jsonb(v_prof));
  end if;

  perform set_config('app.bypass_profile_guard', '1', true);
  update public.profiles set bio = v_clean where id = v_uid returning * into v_prof;

  insert into public.profile_change_logs (user_id, net_id, display_name, email, field_name, old_value, new_value, verified_by, ip, region, device)
  values (v_uid, v_prof.net_id, v_prof.display_name, v_prof.email, 'bio', coalesce(v_old, '未设置'), coalesce(v_clean, '已清空'), 'session',
          nullif(trim(coalesce(p_ip,'')),''), nullif(trim(coalesce(p_region,'')),''), nullif(trim(coalesce(p_device,'')),''));

  return jsonb_build_object('profile', to_jsonb(v_prof));
end;
$$;
grant execute on function public.change_my_bio(text, text, text, text) to authenticated;

-- 11) RPC: Record password change after email verification
create or replace function public.record_password_change_log(
  p_ip text default null,
  p_region text default null,
  p_device text default null
)
returns void
language plpgsql
security definer
set search_path = public
as $$
declare
  v_uid uuid := auth.uid();
  v_prof public.profiles%rowtype;
begin
  if v_uid is null then raise exception '请先登录'; end if;
  if not public.has_recent_email_otp(15) then
    raise exception '请先完成邮箱验证码验证';
  end if;
  select * into v_prof from public.profiles where id = v_uid;
  insert into public.profile_change_logs (user_id, net_id, display_name, email, field_name, old_value, new_value, verified_by, ip, region, device)
  values (v_uid, v_prof.net_id, v_prof.display_name, v_prof.email, 'password', '已加密隐藏', '已通过邮箱验证修改', 'email_otp',
          nullif(trim(coalesce(p_ip,'')),''), nullif(trim(coalesce(p_region,'')),''), nullif(trim(coalesce(p_device,'')),''));
end;
$$;
grant execute on function public.record_password_change_log(text, text, text) to authenticated;

-- 12) Update public profile RPCs to include avatar_url
drop function if exists public.get_public_profiles(uuid[]);
create function public.get_public_profiles(p_ids uuid[])
returns table(id uuid, net_id text, display_name text, avatar_color text, avatar_url text, bio text, role text, created_at timestamptz)
language sql
stable
security definer
set search_path = public
as $$
  select p.id, p.net_id, p.display_name, p.avatar_color, p.avatar_url, p.bio, p.role, p.created_at
  from public.profiles p
  where p.id = any(coalesce(p_ids[1:200], array[]::uuid[]));
$$;
grant execute on function public.get_public_profiles(uuid[]) to anon, authenticated;

drop function if exists public.search_public_users(text);
create function public.search_public_users(p_query text default '')
returns table(id uuid, net_id text, display_name text, avatar_color text, avatar_url text, bio text, role text, created_at timestamptz)
language sql
stable
security definer
set search_path = public
as $$
  select p.id, p.net_id, p.display_name, p.avatar_color, p.avatar_url, p.bio, p.role, p.created_at
  from public.profiles p
  where auth.uid() is not null
    and p.id <> auth.uid()
    and (
      coalesce(trim(p_query), '') = ''
      or p.display_name ilike '%' || trim(p_query) || '%'
      or coalesce(p.net_id, '') ilike '%' || trim(p_query) || '%'
    )
  order by (case when p.role = 'admin' then 0 else 1 end), p.created_at desc
  limit 20;
$$;
grant execute on function public.search_public_users(text) to authenticated;

-- ============================================================
-- Access Control & Download Limits (Guests / Accounts / IP Bans)
-- ============================================================

-- 1) Global download policy singleton
create table if not exists public.access_settings (
  id integer primary key default 1 check (id = 1),
  downloads_enabled boolean not null default true,
  require_login_to_download boolean not null default false,
  guest_daily_limit integer not null default 0 check (guest_daily_limit >= 0),
  user_daily_limit integer not null default 0 check (user_daily_limit >= 0),
  notice_text text,
  updated_at timestamptz not null default now()
);

insert into public.access_settings (id, downloads_enabled, require_login_to_download, guest_daily_limit, user_daily_limit)
values (1, true, false, 0, 0)
on conflict (id) do nothing;

alter table public.access_settings enable row level security;
drop policy if exists "access_settings_select_all" on public.access_settings;
create policy "access_settings_select_all" on public.access_settings
  for select to anon, authenticated using (true);
drop policy if exists "access_settings_update_admin" on public.access_settings;
create policy "access_settings_update_admin" on public.access_settings
  for update to authenticated using (public.is_admin()) with check (public.is_admin());
drop policy if exists "access_settings_insert_admin" on public.access_settings;
create policy "access_settings_insert_admin" on public.access_settings
  for insert to authenticated with check (public.is_admin());

grant select on public.access_settings to anon, authenticated;
grant insert, update on public.access_settings to authenticated;

-- 2) IP & Account restriction / ban rules (admin-only visibility)
create table if not exists public.access_rules (
  id uuid primary key default gen_random_uuid(),
  target_type text not null check (target_type in ('ip', 'user')),
  target_value text not null check (char_length(trim(target_value)) between 1 and 120),
  target_label text,
  scope text not null default 'download' check (scope in ('download', 'full_ban')),
  daily_limit integer check (daily_limit is null or daily_limit >= 0),
  reason text,
  expires_at timestamptz,
  active boolean not null default true,
  created_by uuid references auth.users(id) on delete set null,
  created_at timestamptz not null default now()
);

create index if not exists idx_access_rules_lookup on public.access_rules (active, target_type, target_value);
create index if not exists idx_access_rules_created on public.access_rules (created_at desc);

alter table public.access_rules enable row level security;
drop policy if exists "access_rules_select_admin" on public.access_rules;
create policy "access_rules_select_admin" on public.access_rules
  for select to authenticated using (public.is_admin());
drop policy if exists "access_rules_insert_admin" on public.access_rules;
create policy "access_rules_insert_admin" on public.access_rules
  for insert to authenticated with check (public.is_admin());
drop policy if exists "access_rules_update_admin" on public.access_rules;
create policy "access_rules_update_admin" on public.access_rules
  for update to authenticated using (public.is_admin()) with check (public.is_admin());
drop policy if exists "access_rules_delete_admin" on public.access_rules;
create policy "access_rules_delete_admin" on public.access_rules
  for delete to authenticated using (public.is_admin());

revoke all on public.access_rules from anon;
grant select, insert, update, delete on public.access_rules to authenticated;

-- 3) RPC: check_access_status (returns ONLY caller's effective access & quota)
create or replace function public.check_access_status(p_ip text default null)
returns jsonb
language plpgsql
stable
security definer
set search_path = public
as $$
declare
  v_uid uuid := auth.uid();
  v_ip text := nullif(trim(coalesce(p_ip, '')), '');
  v_is_adm boolean := false;
  v_cfg public.access_settings%rowtype;
  v_full_rule public.access_rules%rowtype;
  v_dl_rule public.access_rules%rowtype;
  v_day_start timestamptz;
  v_today_cnt integer := 0;
  v_eff_limit integer := 0;
  v_can_dl boolean := true;
  v_block_code text := '';
  v_dl_reason text := null;
  v_dl_exp timestamptz := null;
begin
  if v_uid is not null then
    v_is_adm := public.is_admin();
  end if;

  select * into v_cfg from public.access_settings where id = 1;
  if not found then
    v_cfg.downloads_enabled := true;
    v_cfg.require_login_to_download := false;
    v_cfg.guest_daily_limit := 0;
    v_cfg.user_daily_limit := 0;
    v_cfg.notice_text := null;
  end if;

  -- Check full site ban (skip admins so they never lock themselves out)
  if not v_is_adm then
    select r.* into v_full_rule
    from public.access_rules r
    where r.active = true
      and r.scope = 'full_ban'
      and (r.expires_at is null or r.expires_at > now())
      and (
        (v_uid is not null and r.target_type = 'user' and lower(trim(r.target_value)) = lower(v_uid::text))
        or (v_ip is not null and r.target_type = 'ip' and (
          v_ip = trim(r.target_value)
          or (right(trim(r.target_value), 1) = '.' and v_ip like trim(r.target_value) || '%')
          or (right(trim(r.target_value), 1) = '*' and v_ip like replace(trim(r.target_value), '*', '%'))
        ))
      )
    order by (case when r.target_type = 'user' then 0 else 1 end), r.created_at desc
    limit 1;

    if found then
      return jsonb_build_object(
        'site_blocked', true,
        'site_reason', coalesce(nullif(trim(v_full_rule.reason), ''), '你的账号或当前 IP 已被管理员限制访问'),
        'site_expires_at', v_full_rule.expires_at,
        'can_download', false,
        'dl_block_code', 'banned',
        'dl_reason', coalesce(nullif(trim(v_full_rule.reason), ''), '你的账号或当前 IP 已被管理员封禁'),
        'dl_expires_at', v_full_rule.expires_at,
        'downloads_enabled', v_cfg.downloads_enabled,
        'require_login', v_cfg.require_login_to_download,
        'downloads_today', 0,
        'daily_limit', 0,
        'notice_text', v_cfg.notice_text
      );
    end if;
  end if;

  -- Compute today's download count (Asia/Shanghai midnight boundary)
  v_day_start := (date_trunc('day', now() at time zone 'Asia/Shanghai') at time zone 'Asia/Shanghai');
  if v_uid is not null then
    select count(*) into v_today_cnt
    from public.download_logs
    where user_id = v_uid and created_at >= v_day_start;
  elsif v_ip is not null then
    select count(*) into v_today_cnt
    from public.download_logs
    where user_id is null and ip = v_ip and created_at >= v_day_start;
  end if;

  v_eff_limit := case when v_uid is not null then v_cfg.user_daily_limit else v_cfg.guest_daily_limit end;

  -- Check download-scope rule (prefer block/limit=0 over positive override, user rule over IP rule)
  if not v_is_adm then
    select r.* into v_dl_rule
    from public.access_rules r
    where r.active = true
      and r.scope = 'download'
      and (r.expires_at is null or r.expires_at > now())
      and (
        (v_uid is not null and r.target_type = 'user' and lower(trim(r.target_value)) = lower(v_uid::text))
        or (v_ip is not null and r.target_type = 'ip' and (
          v_ip = trim(r.target_value)
          or (right(trim(r.target_value), 1) = '.' and v_ip like trim(r.target_value) || '%')
          or (right(trim(r.target_value), 1) = '*' and v_ip like replace(trim(r.target_value), '*', '%'))
        ))
      )
    order by
      (case when coalesce(r.daily_limit, 0) = 0 then 0 else 1 end),
      (case when r.target_type = 'user' then 0 else 1 end),
      r.created_at desc
    limit 1;

    if found then
      if coalesce(v_dl_rule.daily_limit, 0) = 0 then
        v_can_dl := false;
        v_block_code := 'banned';
        v_dl_reason := coalesce(nullif(trim(v_dl_rule.reason), ''), '你的账号或当前 IP 已被管理员限制下载');
        v_dl_exp := v_dl_rule.expires_at;
        v_eff_limit := 0;
      else
        v_eff_limit := v_dl_rule.daily_limit;
      end if;
    end if;
  end if;

  if v_can_dl and not v_cfg.downloads_enabled and not v_is_adm then
    v_can_dl := false;
    v_block_code := 'paused';
    v_dl_reason := coalesce(nullif(trim(v_cfg.notice_text), ''), '管理员已暂停全站图纸下载，请稍后再试。');
  elsif v_can_dl and v_cfg.require_login_to_download and v_uid is null then
    v_can_dl := false;
    v_block_code := 'login_required';
    v_dl_reason := '管理员已开启登录下载限制，请先登录或注册账号后再下载图纸。';
  elsif v_can_dl and not v_is_adm and v_eff_limit > 0 and v_today_cnt >= v_eff_limit then
    v_can_dl := false;
    v_block_code := 'quota_exceeded';
    v_dl_reason := format('今日下载次数已达上限（%s / %s 次），次日 00:00（北京时间）自动恢复。', v_today_cnt, v_eff_limit);
  end if;

  return jsonb_build_object(
    'site_blocked', false,
    'site_reason', null,
    'site_expires_at', null,
    'can_download', v_can_dl,
    'dl_block_code', v_block_code,
    'dl_reason', v_dl_reason,
    'dl_expires_at', v_dl_exp,
    'downloads_enabled', v_cfg.downloads_enabled,
    'require_login', v_cfg.require_login_to_download,
    'downloads_today', v_today_cnt,
    'daily_limit', v_eff_limit,
    'notice_text', v_cfg.notice_text
  );
end;
$$;

grant execute on function public.check_access_status(text) to anon, authenticated;

-- ============================================================
-- Custom Commission Orders & Admin Custom Email Logs
-- ============================================================

-- 1) Custom orders table (PDF email delivery tracking)
create table if not exists public.custom_orders (
  order_no text primary key,
  user_id uuid references auth.users(id) on delete set null,
  contact_name text,
  contact_email text not null check (char_length(trim(contact_email)) between 5 and 160),
  contact_channel text,
  tier text not null default '简模定制',
  complexity text not null default '常规涂装',
  exclusivity text not null default 'public',
  scale text not null default '1:120',
  aircraft text not null check (char_length(trim(aircraft)) between 1 and 120),
  livery text not null check (char_length(trim(livery)) between 1 and 180),
  registration text,
  note text,
  quoted_price text,
  estimated_days text,
  status text not null default '待确认' check (status in ('待确认','制作中','待验收','已通过邮件交付','已取消')),
  progress_pct integer not null default 15 check (progress_pct between 0 and 100),
  status_note text,
  timeline jsonb not null default '[]'::jsonb,
  delivered_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists idx_custom_orders_user on public.custom_orders (user_id, created_at desc);
create index if not exists idx_custom_orders_status on public.custom_orders (status, updated_at desc);
create index if not exists idx_custom_orders_created on public.custom_orders (created_at desc);

alter table public.custom_orders enable row level security;
drop policy if exists "custom_orders_select_own_or_admin" on public.custom_orders;
create policy "custom_orders_select_own_or_admin" on public.custom_orders
  for select to authenticated using (auth.uid() = user_id or public.is_admin());
drop policy if exists "custom_orders_insert_admin" on public.custom_orders;
create policy "custom_orders_insert_admin" on public.custom_orders
  for insert to authenticated with check (public.is_admin());
drop policy if exists "custom_orders_update_admin" on public.custom_orders;
create policy "custom_orders_update_admin" on public.custom_orders
  for update to authenticated using (public.is_admin()) with check (public.is_admin());
drop policy if exists "custom_orders_delete_admin" on public.custom_orders;
create policy "custom_orders_delete_admin" on public.custom_orders
  for delete to authenticated using (public.is_admin());

revoke all on public.custom_orders from anon;
grant select, insert, update, delete on public.custom_orders to authenticated;

-- Helper: mask email for public order status lookups
create or replace function public.mask_email(p_email text)
returns text
language plpgsql
immutable
as $$
declare
  v_local text;
  v_dom text;
begin
  if p_email is null or position('@' in p_email) = 0 then return '—'; end if;
  v_local := split_part(p_email, '@', 1);
  v_dom := split_part(p_email, '@', 2);
  if char_length(v_local) <= 2 then
    return left(v_local, 1) || '***@' || v_dom;
  end if;
  return left(v_local, 2) || '***' || '@' || v_dom;
end;
$$;

-- RPC: Create a custom order (guest or logged-in user)
create or replace function public.create_custom_order(
  p_aircraft text,
  p_livery text,
  p_contact_email text,
  p_contact_name text default null,
  p_contact_channel text default null,
  p_tier text default '简模定制',
  p_complexity text default '常规涂装',
  p_exclusivity text default 'public',
  p_scale text default '1:120',
  p_registration text default null,
  p_note text default null,
  p_quoted_price text default null
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_email text := trim(coalesce(p_contact_email, ''));
  v_ac text := trim(coalesce(p_aircraft, ''));
  v_liv text := trim(coalesce(p_livery, ''));
  v_no text;
  v_tries integer := 0;
  v_tl jsonb;
  v_row public.custom_orders%rowtype;
begin
  if char_length(v_ac) < 1 or char_length(v_ac) > 120 then
    raise exception '请填写期望机型（1–120 字）';
  end if;
  if char_length(v_liv) < 1 or char_length(v_liv) > 180 then
    raise exception '请填写航司或涂装主题（1–180 字）';
  end if;
  if v_email !~ '^[^@\s]+@[^@\s]+\.[^@\s]+$' then
    raise exception '请填写有效的接收邮箱，用于最终投递 PDF 图纸';
  end if;

  loop
    v_tries := v_tries + 1;
    v_no := 'OD-' || to_char(now() at time zone 'Asia/Shanghai', 'YYMMDD') || '-' || upper(substring(md5(gen_random_uuid()::text) from 1 for 4));
    exit when not exists (select 1 from public.custom_orders where order_no = v_no);
    if v_tries > 10 then raise exception '生成单号失败，请重试'; end if;
  end loop;

  v_tl := jsonb_build_array(
    jsonb_build_object(
      'time', to_char(now() at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
      'status', '待确认',
      'note', '定制需求已提交，等待创作者确认需求与报价。'
    )
  );

  insert into public.custom_orders (
    order_no, user_id, contact_name, contact_email, contact_channel,
    tier, complexity, exclusivity, scale, aircraft, livery,
    registration, note, quoted_price, status, progress_pct, status_note, timeline
  ) values (
    v_no, auth.uid(),
    nullif(trim(coalesce(p_contact_name, '')), ''),
    v_email,
    nullif(trim(coalesce(p_contact_channel, '')), ''),
    coalesce(nullif(trim(p_tier), ''), '简模定制'),
    coalesce(nullif(trim(p_complexity), ''), '常规涂装'),
    case when p_exclusivity = 'private' then 'private' else 'public' end,
    coalesce(nullif(trim(p_scale), ''), '1:120'),
    v_ac, v_liv,
    nullif(trim(coalesce(p_registration, '')), ''),
    nullif(trim(coalesce(p_note, '')), ''),
    nullif(trim(coalesce(p_quoted_price, '')), ''),
    '待确认', 15,
    '需求已收到，请保留单号并留意小红书私信或邮箱通知。',
    v_tl
  ) returning * into v_row;

  return jsonb_build_object(
    'order_no', v_row.order_no,
    'status', v_row.status,
    'progress_pct', v_row.progress_pct,
    'created_at', v_row.created_at
  );
end;
$$;
grant execute on function public.create_custom_order(text,text,text,text,text,text,text,text,text,text,text,text) to anon, authenticated;

-- RPC: Public order status lookup by exact order_no (masks email for privacy)
create or replace function public.lookup_custom_order(p_order_no text)
returns jsonb
language plpgsql
stable
security definer
set search_path = public
as $$
declare
  v_code text := upper(trim(coalesce(p_order_no, '')));
  v_row public.custom_orders%rowtype;
  v_show_email boolean := false;
begin
  if char_length(v_code) < 4 then
    return jsonb_build_object('found', false, 'error', '请输入完整的定制单号（如 OD-261225-A3F8）');
  end if;

  select * into v_row from public.custom_orders where upper(order_no) = v_code limit 1;
  if not found then
    return jsonb_build_object('found', false, 'error', '未查到该单号，请核对是否输入有误。');
  end if;

  v_show_email := (auth.uid() is not null and (v_row.user_id = auth.uid() or public.is_admin()));

  return jsonb_build_object(
    'found', true,
    'order_no', v_row.order_no,
    'tier', v_row.tier,
    'complexity', v_row.complexity,
    'exclusivity', v_row.exclusivity,
    'scale', v_row.scale,
    'aircraft', v_row.aircraft,
    'livery', v_row.livery,
    'registration', v_row.registration,
    'contact_name', v_row.contact_name,
    'contact_email_masked', case when v_show_email then v_row.contact_email else public.mask_email(v_row.contact_email) end,
    'quoted_price', v_row.quoted_price,
    'estimated_days', v_row.estimated_days,
    'status', v_row.status,
    'progress_pct', v_row.progress_pct,
    'status_note', v_row.status_note,
    'timeline', v_row.timeline,
    'delivered_at', v_row.delivered_at,
    'created_at', v_row.created_at,
    'updated_at', v_row.updated_at
  );
end;
$$;
grant execute on function public.lookup_custom_order(text) to anon, authenticated;

-- 2) Admin custom email send logs
create table if not exists public.email_logs (
  id uuid primary key default gen_random_uuid(),
  to_addrs text not null,
  cc_addrs text,
  subject text not null,
  heading text,
  body_preview text,
  order_no text,
  status text not null default 'sent' check (status in ('sent', 'failed')),
  error_msg text,
  sent_by uuid references auth.users(id) on delete set null,
  created_at timestamptz not null default now()
);
create index if not exists idx_email_logs_created on public.email_logs (created_at desc);

alter table public.email_logs enable row level security;
drop policy if exists "email_logs_admin_select" on public.email_logs;
create policy "email_logs_admin_select" on public.email_logs
  for select to authenticated using (public.is_admin());
drop policy if exists "email_logs_admin_insert" on public.email_logs;
create policy "email_logs_admin_insert" on public.email_logs
  for insert to authenticated with check (public.is_admin());
drop policy if exists "email_logs_admin_delete" on public.email_logs;
create policy "email_logs_admin_delete" on public.email_logs
  for delete to authenticated using (public.is_admin());

revoke all on public.email_logs from anon;
grant select, insert, delete on public.email_logs to authenticated;
