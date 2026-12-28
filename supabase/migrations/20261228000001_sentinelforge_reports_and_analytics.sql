-- SentinelForge Supabase Schema: Reports, ML Alerts & Attack Verification Runs
-- Apply in Supabase SQL Editor or via `supabase db push`.
-- Enables Row-Level Security (RLS) on every table for strict multi-tenant isolation.

create extension if not exists pgcrypto;

-- 1. Persisted Security, Compliance, Attack & Zero-Day Reports
create table if not exists public.sf_reports (
  id uuid primary key default gen_random_uuid(),
  org_id text not null,
  created_by text not null,
  report_kind text not null default 'executive-dossier'
    check (report_kind in ('executive-dossier', 'attack-simulation', 'ml-scan', 'device-lab', 'zero-day-hunt', 'compliance-vex')),
  title text not null,
  device_id text,
  firmware_id text,
  severity text not null default 'info'
    check (severity in ('critical', 'high', 'medium', 'low', 'info')),
  risk_score numeric(5,2) not null default 0 check (risk_score >= 0 and risk_score <= 100),
  findings_count integer not null default 0 check (findings_count >= 0),
  cves_count integer not null default 0 check (cves_count >= 0),
  provenance text not null default 'engine-corroborated',
  sha256_digest text not null,
  summary text not null default '',
  payload jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);

create index if not exists idx_sf_reports_org_created
  on public.sf_reports (org_id, created_at desc);
create index if not exists idx_sf_reports_org_kind
  on public.sf_reports (org_id, report_kind);
create index if not exists idx_sf_reports_org_severity
  on public.sf_reports (org_id, severity);
create index if not exists idx_sf_reports_payload_gin
  on public.sf_reports using gin (payload);

-- 2. Real-Time ML Vulnerability Alerts (longitudinal analytics history)
create table if not exists public.sf_ml_alerts (
  id text primary key,
  org_id text not null,
  source_label text not null,
  firmware_id text,
  risk_score numeric(5,2) not null check (risk_score >= 0 and risk_score <= 100),
  risk_tier text not null check (risk_tier in ('critical', 'high', 'medium', 'low')),
  probability numeric(6,5) not null,
  confidence numeric(6,5) not null,
  top_categories text[] not null default '{}',
  latency_ms numeric(10,3) not null default 0,
  created_at timestamptz not null default now()
);

create index if not exists idx_sf_ml_alerts_org_created
  on public.sf_ml_alerts (org_id, created_at desc);
create index if not exists idx_sf_ml_alerts_org_tier
  on public.sf_ml_alerts (org_id, risk_tier);

-- 3. Attack Simulator Terminal Verification Receipts
create table if not exists public.sf_attack_runs (
  id text primary key,
  org_id text not null,
  user_id text not null,
  execution_mode text not null,
  provenance text not null,
  false_positive_risk text not null check (false_positive_risk in ('low', 'moderate', 'high')),
  scenarios_count integer not null default 0,
  corroborated_checks integer not null default 0,
  digest_algorithm text not null,
  digest_hex text not null,
  summary text not null default '',
  metadata jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);

create index if not exists idx_sf_attack_runs_org_created
  on public.sf_attack_runs (org_id, created_at desc);

-- 4. Daily Aggregated Analytics View (security_invoker enforces caller RLS)
create or replace view public.sf_analytics_daily
  with (security_invoker = true) as
select
  org_id,
  date_trunc('day', created_at)::date as day,
  count(*)::int as total_reports,
  count(*) filter (where severity = 'critical')::int as critical_reports,
  count(*) filter (where severity = 'high')::int as high_reports,
  count(*) filter (where severity = 'medium')::int as medium_reports,
  count(*) filter (where severity = 'low')::int as low_reports,
  round(avg(risk_score)::numeric, 2) as avg_risk_score,
  coalesce(sum(findings_count), 0)::int as total_findings,
  coalesce(sum(cves_count), 0)::int as total_cves
from public.sf_reports
group by org_id, date_trunc('day', created_at)::date;

-- Enable Row-Level Security on all tenant tables
alter table public.sf_reports enable row level security;
alter table public.sf_ml_alerts enable row level security;
alter table public.sf_attack_runs enable row level security;

-- Service role policies (used by SentinelForge API server)
drop policy if exists sf_reports_service_all on public.sf_reports;
create policy sf_reports_service_all on public.sf_reports
  for all to service_role using (true) with check (true);

drop policy if exists sf_ml_alerts_service_all on public.sf_ml_alerts;
create policy sf_ml_alerts_service_all on public.sf_ml_alerts
  for all to service_role using (true) with check (true);

drop policy if exists sf_attack_runs_service_all on public.sf_attack_runs;
create policy sf_attack_runs_service_all on public.sf_attack_runs
  for all to service_role using (true) with check (true);

-- Org-scoped read policies for authenticated Supabase JWT sessions
drop policy if exists sf_reports_org_read on public.sf_reports;
create policy sf_reports_org_read on public.sf_reports
  for select to authenticated using (org_id = coalesce(auth.jwt() ->> 'org_id', ''));

drop policy if exists sf_ml_alerts_org_read on public.sf_ml_alerts;
create policy sf_ml_alerts_org_read on public.sf_ml_alerts
  for select to authenticated using (org_id = coalesce(auth.jwt() ->> 'org_id', ''));

drop policy if exists sf_attack_runs_org_read on public.sf_attack_runs;
create policy sf_attack_runs_org_read on public.sf_attack_runs
  for select to authenticated using (org_id = coalesce(auth.jwt() ->> 'org_id', ''));
