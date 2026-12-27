-- Generic example migrations for the offline --rls audit.
-- public.items is granted to anon and authenticated, but Row Level Security
-- is not enabled. public.item_notes enables RLS and defines a select policy.

create table public.items (
  id uuid primary key,
  title text not null
);

grant select on public.items to anon, authenticated;

create table public.item_notes (
  id uuid primary key,
  item_id uuid not null references public.items (id),
  body text not null
);

alter table public.item_notes enable row level security;

create policy item_notes_select
  on public.item_notes
  for select
  to anon, authenticated
  using (true);
