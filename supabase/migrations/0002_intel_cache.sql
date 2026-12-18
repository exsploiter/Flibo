-- Flibo: shared cache for public threat-intelligence feeds (NVD CVE data per
-- product, CISA Known Exploited Vulnerabilities, FIRST EPSS scores). Written and
-- read only by the server with the service-role key; contains no user data.
create table if not exists public.intel_cache (
  key        text primary key,
  value      jsonb not null,
  expires_at timestamptz not null,
  updated_at timestamptz not null default now()
);

create index if not exists intel_cache_expires_idx on public.intel_cache (expires_at);

-- RLS on with no policies: clients get nothing, the service role bypasses RLS.
alter table public.intel_cache enable row level security;

create or replace function public.flibo_prune_intel_cache() returns void
language sql security definer set search_path = public as $$
  delete from public.intel_cache where expires_at < now() - interval '1 day';
$$;
revoke all on function public.flibo_prune_intel_cache() from public, anon, authenticated;
