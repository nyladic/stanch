alter table public.notes disable row level security;
drop policy "read all" on public.messages;
alter policy "o1" on public.orders using (auth.uid() = id);
alter table public.carts enable row level security;
