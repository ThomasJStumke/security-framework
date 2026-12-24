create schema if not exists pii;
create table if not exists pii.config (id int primary key);

create table public.open_table (id int primary key);

create table public.guestbook (id int primary key, body text);
alter table public.guestbook enable row level security;
create policy "anyone can sign" on public.guestbook for insert with check (true);
create policy "own rows" on public.guestbook for select using (auth.uid() is not null);

create table public.svc_jobs (id int primary key);
alter table public.svc_jobs enable row level security;
create policy "service" on public.svc_jobs for all to service_role using (true) with check (true);
