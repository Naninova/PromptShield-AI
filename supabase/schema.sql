-- PromptShield Supabase Schema & Row-Level Security (RLS)
-- Run this in your Supabase SQL Editor to enable persistent cloud storage.

create table if not exists public.security_events (
  id bigint generated always as identity primary key,
  created_at timestamptz default now() not null,
  timestamp text not null,
  request_id text not null,
  threat_category text not null,
  detected_categories jsonb default '[]'::jsonb not null,
  risk_score integer not null check (risk_score >= 0 and risk_score <= 100),
  decision text not null check (decision in ('ALLOW', 'WARN', 'BLOCK')),
  findings_count integer default 0 not null,
  explanation text default '' not null,
  user_id text
);

create index if not exists idx_security_events_user_id on public.security_events(user_id);
create index if not exists idx_security_events_timestamp on public.security_events(timestamp desc);

alter table public.security_events enable row level security;

-- Authenticated users can read/delete only their own events if querying directly;
-- the FastAPI backend uses SUPABASE_SERVICE_ROLE_KEY server-side and filters by verified JWT user_id.
create policy "Users can view own security events"
  on public.security_events
  for select
  using (auth.uid()::text = user_id);
