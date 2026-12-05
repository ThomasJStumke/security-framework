create table public.server_only_log (id uuid primary key);
alter table public.server_only_log enable row level security;
create table public.widgets (id uuid primary key);
alter table public.widgets enable row level security;
create table public.server_route_only (id uuid primary key);
alter table public.server_route_only enable row level security;
create table public.server_fn_only (id uuid primary key);
alter table public.server_fn_only enable row level security;
