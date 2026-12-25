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
