create table public.items (id int, owner uuid);
alter table public.items enable row level security;
create function public.risky() returns int language sql security definer as $$ select 1 $$;
create function public.safe() returns int language sql security definer set search_path = '' as $$ select 1 $$;
create view public.item_view as select * from public.items;
create view public.item_view_ok with (security_invoker = true) as select * from public.items;
create policy "any upload" on storage.objects for insert with check (true);
create policy "scoped" on storage.objects for select using (bucket_id = 'avatars');
create policy "trust" on public.items for update using ((auth.jwt() -> 'user_metadata' ->> 'role') = 'admin');
