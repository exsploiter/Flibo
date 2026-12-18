-- Flibo: change tracking. Each finished scan stores its comparison with the
-- previous finished scan of the same target (counts + resolved findings).
alter table public.scans add column if not exists diff jsonb;

-- Baseline lookup: a user's scans of one target, newest first.
create index if not exists scans_user_target_idx on public.scans (user_id, target, created_at desc);
