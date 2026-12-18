-- Flibo: AI-written executive summary and fix plan per scan (generated on request).
alter table public.scans add column if not exists ai jsonb;
