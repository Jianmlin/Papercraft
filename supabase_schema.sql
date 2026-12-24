-- ============================================================
-- Papercraft · Supabase Schema
-- 1. Real atomic download counts (model_downloads + RPC)
-- 2. User profiles (linked to Supabase Auth)
-- 3. WeChat Moments-style message board (posts / likes / comments)
-- Run this once in Supabase Dashboard -> SQL Editor.
-- ============================================================

-- 1) Profiles (display name & square avatar color)
create table if not exists public.profiles (
  id uuid primary key references auth.users (id) on delete cascade,
  display_name text not null check (char_length(display_name) between 1 and 32),
  avatar_color text not null default '#141413',
  created_at timestamptz not null default now()
);

alter table public.profiles enable row level security;

create policy "profiles_select_all" on public.profiles
  for select using (true);

create policy "profiles_insert_own" on public.profiles
  for insert with check (auth.uid() = id);

create policy "profiles_update_own" on public.profiles
  for update using (auth.uid() = id);

-- Automatically create profile row on signup using user_metadata.display_name
create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
begin
  insert into public.profiles (id, display_name, avatar_color)
  values (
    new.id,
    coalesce(nullif(trim(new.raw_user_meta_data->>'display_name'), ''), split_part(new.email, '@', 1)),
    coalesce(nullif(trim(new.raw_user_meta_data->>'avatar_color'), ''), '#141413')
  )
  on conflict (id) do nothing;
  return new;
end;
$$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
  after insert on auth.users
  for each row execute procedure public.handle_new_user();

-- 2) Real download counts (atomic increment via RPC)
create table if not exists public.model_downloads (
  model_id text primary key,
  download_count bigint not null default 0,
  updated_at timestamptz not null default now()
);

alter table public.model_downloads enable row level security;

create policy "downloads_select_all" on public.model_downloads
  for select using (true);

-- Atomic RPC callable by both anon & authenticated visitors
create or replace function public.increment_download(p_model_id text)
returns bigint
language plpgsql
security definer
set search_path = public
as $$
declare
  new_count bigint;
begin
  if p_model_id is null or char_length(p_model_id) = 0 or char_length(p_model_id) > 64 then
    raise exception 'invalid model_id';
  end if;

  insert into public.model_downloads (model_id, download_count, updated_at)
  values (p_model_id, 1, now())
  on conflict (model_id) do update
    set download_count = public.model_downloads.download_count + 1,
        updated_at = now()
  returning download_count into new_count;

  return new_count;
end;
$$;

grant execute on function public.increment_download(text) to anon, authenticated;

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

create policy "posts_select_all" on public.moments_posts
  for select using (true);

create policy "posts_insert_auth" on public.moments_posts
  for insert with check (auth.uid() = user_id);

create policy "posts_delete_own" on public.moments_posts
  for delete using (auth.uid() = user_id);

create table if not exists public.moments_likes (
  post_id uuid not null references public.moments_posts (id) on delete cascade,
  user_id uuid not null references auth.users (id) on delete cascade,
  author_name text not null,
  created_at timestamptz not null default now(),
  primary key (post_id, user_id)
);

alter table public.moments_likes enable row level security;

create policy "likes_select_all" on public.moments_likes
  for select using (true);

create policy "likes_insert_auth" on public.moments_likes
  for insert with check (auth.uid() = user_id);

create policy "likes_delete_own" on public.moments_likes
  for delete using (auth.uid() = user_id);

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

create policy "comments_select_all" on public.moments_comments
  for select using (true);

create policy "comments_insert_auth" on public.moments_comments
  for insert with check (auth.uid() = user_id);

create policy "comments_delete_own" on public.moments_comments
  for delete using (auth.uid() = user_id);

-- Helpful indexes
create index if not exists idx_moments_posts_created on public.moments_posts (created_at desc);
create index if not exists idx_moments_comments_post on public.moments_comments (post_id, created_at asc);
