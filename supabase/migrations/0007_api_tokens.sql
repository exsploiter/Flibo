-- Flibo: personal access tokens for the public API.
-- Only a SHA-256 hash of each token is stored; the token itself is shown once.

create table if not exists public.api_tokens (
  id            text primary key,
  user_id       uuid not null references auth.users (id) on delete cascade,
  name          text not null,
  prefix        text not null,
  token_hash    text not null unique,
  scopes        jsonb not null default '["read"]'::jsonb,
  created_at    timestamptz not null default now(),
  last_used_at  timestamptz,
  expires_at    timestamptz
);

create index if not exists api_tokens_user_idx on public.api_tokens (user_id, created_at desc);

-- Server-only table: no client policy, so the publishable key can't read hashes.
alter table public.api_tokens enable row level security;
