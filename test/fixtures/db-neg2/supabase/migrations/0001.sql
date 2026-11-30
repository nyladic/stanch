create table public.t1 (id int);
create table public.t2 (id int);
alter table public.t1 enable row level security;
alter table public.t2 enable row level security;
create policy p on public.messages for select to service_role using (true);
create table public.messages (id int, body text);
alter table public.messages enable row level security;
create policy p2 on public.messages for select to service_role using (true);
