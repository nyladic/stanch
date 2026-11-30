-- a comment: create table public.ghost (id int);
create table public.countries (
  code text primary key,
  name text
);
alter table public.countries enable row level security;
create policy "public read" on public.countries for select using (true);

create table public.profiles (
  id uuid primary key,
  email text,
  role text default 'user'
);
alter table public.profiles enable row level security;
create policy "upd" on public.profiles for update using (auth.uid() = id) with check (auth.uid() = id);

create table public.settings (id int, plan text);
alter table public.settings enable row level security;
create policy "u" on public.settings for update using (auth.uid() = id);
revoke update on public.settings from authenticated;
grant update (theme) on public.settings to authenticated;

create table private_stuff (id int);
create table auth.extra (id int);
insert into storage.buckets (id, name, public) values ('avatars', 'avatars', true);
insert into storage.buckets (id, name, public) values ('invoices', 'invoices', false);
create function public.f() returns void as $$ begin create table public.inner (x int); end $$ language plpgsql;
