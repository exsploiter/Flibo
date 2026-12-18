-- Flibo: scheduled monitors (recurring scans) and alerting.

create table if not exists public.monitors (
  id                  text primary key,
  user_id             uuid not null references auth.users (id) on delete cascade,
  name                text not null,
  targets             jsonb not null default '[]'::jsonb,
  config              jsonb not null,
  interval            text not null check (interval in ('hourly', '6h', 'daily', 'weekly')),
  enabled             boolean not null default true,
  alert_min_severity  text not null default 'high'
                      check (alert_min_severity in ('critical', 'high', 'medium', 'low', 'info')),
  alert_on_resolved   boolean not null default false,
  next_run_at         timestamptz not null,
  last_run_at         timestamptz,
  last_scan_ids       jsonb,
  last_error          text,
  created_at          timestamptz not null default now()
);

create index if not exists monitors_user_idx on public.monitors (user_id, created_at desc);
create index if not exists monitors_due_idx on public.monitors (next_run_at) where enabled;

alter table public.monitors enable row level security;
drop policy if exists "own monitors readable" on public.monitors;
create policy "own monitors readable" on public.monitors
  for select to authenticated using (user_id = (select auth.uid()));

-- Which monitor launched a scan, and what happened to its alert.
alter table public.scans add column if not exists monitor_id text;
alter table public.scans add column if not exists alert jsonb;
create index if not exists scans_monitor_idx on public.scans (monitor_id) where monitor_id is not null;

-- ---------------------------------------------------------------- scheduler
-- Monitors run when something calls POST /api/internal/cron. On Supabase the
-- simplest scheduler is pg_cron + pg_net (Dashboard → Integrations → enable
-- both). Then run this once, with your deployment URL and FLIBO_CRON_SECRET:
--
--   select cron.schedule(
--     'flibo-monitors',
--     '*/10 * * * *',
--     $$ select net.http_post(
--          url     := 'https://YOUR-APP.vercel.app/api/internal/cron',
--          headers := jsonb_build_object('Authorization', 'Bearer YOUR_FLIBO_CRON_SECRET')
--        ) $$
--   );
--
-- The same job can also prune old live events:
--   select cron.schedule('flibo-prune-events', '17 3 * * *', 'select public.flibo_prune_events()');
