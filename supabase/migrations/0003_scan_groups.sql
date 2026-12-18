-- Flibo: multi-target launches. Each host gets its own scan; scans launched
-- together share a group id and wait in status 'queued' until a slot frees.
alter table public.scans add column if not exists group_id    text;
alter table public.scans add column if not exists group_index integer;
alter table public.scans add column if not exists group_size  integer;

alter table public.scans drop constraint if exists scans_status_check;
alter table public.scans add constraint scans_status_check
  check (status in ('queued', 'running', 'complete', 'partial', 'failed', 'cancelled'));

create index if not exists scans_group_idx on public.scans (group_id) where group_id is not null;
create index if not exists scans_queued_idx on public.scans (user_id, created_at) where status = 'queued';
