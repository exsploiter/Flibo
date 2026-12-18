-- Flibo schema for Supabase (public deployment).
-- Apply with: Supabase Dashboard → SQL Editor → paste & run, or `supabase db push`.
--
-- The Flibo server talks to these tables with the service-role key and enforces
-- ownership itself. Row-level security is enabled anyway so that the public
-- anon/publishable key can never read another user's data directly.

-- ---------------------------------------------------------------- scans
create table if not exists public.scans (
  id           text primary key,
  user_id      uuid not null references auth.users (id) on delete cascade,
  name         text not null,
  target       text not null,
  targets      jsonb not null default '[]'::jsonb,
  tags         jsonb not null default '[]'::jsonb,
  config       jsonb not null,
  status       text not null check (status in ('running', 'complete', 'partial', 'failed', 'cancelled')),
  paused       boolean not null default false,
  pinned       boolean not null default false,
  agents       jsonb not null default '[]'::jsonb,
  findings     jsonb not null default '[]'::jsonb,
  graph        jsonb,
  created_at   timestamptz not null default now(),
  finished_at  timestamptz,
  -- execution lease: which worker invocation owns the scan, and until when
  lease_owner  text,
  lease_until  timestamptz
);

create index if not exists scans_user_created_idx on public.scans (user_id, created_at desc);
create index if not exists scans_running_idx on public.scans (status) where status = 'running';

-- ---------------------------------------------------------------- scan events
-- Append-only live feed (logs, progress, agent transitions) polled by clients.
create table if not exists public.scan_events (
  seq         bigint generated always as identity primary key,
  scan_id     text not null references public.scans (id) on delete cascade,
  type        text not null,
  data        jsonb not null,
  created_at  timestamptz not null default now()
);

create index if not exists scan_events_scan_seq_idx on public.scan_events (scan_id, seq);
create index if not exists scan_events_created_idx on public.scan_events (created_at);

-- ---------------------------------------------------------------- settings
create table if not exists public.user_settings (
  user_id     uuid primary key references auth.users (id) on delete cascade,
  settings    jsonb not null default '{}'::jsonb,
  updated_at  timestamptz not null default now()
);

-- ---------------------------------------------------------------- verified domains
create table if not exists public.verified_domains (
  user_id      uuid not null references auth.users (id) on delete cascade,
  domain       text not null,
  token        text not null,
  verified_at  timestamptz,
  created_at   timestamptz not null default now(),
  primary key (user_id, domain)
);

-- ---------------------------------------------------------------- row-level security
alter table public.scans            enable row level security;
alter table public.scan_events      enable row level security;
alter table public.user_settings    enable row level security;
alter table public.verified_domains enable row level security;

drop policy if exists "own scans readable" on public.scans;
create policy "own scans readable" on public.scans
  for select to authenticated using (user_id = (select auth.uid()));

drop policy if exists "own scan events readable" on public.scan_events;
create policy "own scan events readable" on public.scan_events
  for select to authenticated using (
    exists (select 1 from public.scans s where s.id = scan_id and s.user_id = (select auth.uid()))
  );

drop policy if exists "own domains readable" on public.verified_domains;
create policy "own domains readable" on public.verified_domains
  for select to authenticated using (user_id = (select auth.uid()));

-- user_settings may hold API keys: no client-side policy at all (server only).

-- ---------------------------------------------------------------- housekeeping
-- Live events are only needed while a scan runs; findings and logs are kept on
-- the scan row. Call periodically (e.g. from a Supabase cron job):
--   select public.flibo_prune_events();
create or replace function public.flibo_prune_events() returns void
language sql security definer set search_path = public as $$
  delete from public.scan_events where created_at < now() - interval '2 days';
$$;
revoke all on function public.flibo_prune_events() from public, anon, authenticated;
