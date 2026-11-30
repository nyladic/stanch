create table public.notes (
  id uuid primary key,
  body text
);

create table public.messages (
  id uuid primary key,
  body text not null
);
alter table public.messages enable row level security;
create policy "read all" on public.messages for select using (true);

create table public.profiles (
  id uuid primary key,
  email text,
  role text default 'user'
);
alter table public.profiles enable row level security;
create policy "upd" on public.profiles for update using (auth.uid() = id);

insert into storage.buckets (id, name, public) values ('invoices', 'invoices', true);
update storage.buckets set public = true where id = 'kyc-docs';
