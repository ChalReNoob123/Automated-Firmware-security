-- Migration 013: Persist tamper-evident SIEM events, 24/7 watchdog diagnostic
-- incidents, and multi-user XR spatial collaboration presence in PostgreSQL so
-- state survives pod restarts and horizontal API scaling.

CREATE TABLE IF NOT EXISTS siem_events (
  seq BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  org_id UUID REFERENCES orgs(id) ON DELETE SET NULL,
  user_id UUID REFERENCES users(id) ON DELETE SET NULL,
  target_id TEXT,
  event TEXT NOT NULL,
  severity TEXT NOT NULL,
  ip INET,
  prev_hash CHAR(64) NOT NULL,
  entry_hash CHAR(64) NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS siem_events_org_seq ON siem_events(org_id, seq DESC);

CREATE TABLE IF NOT EXISTS watchdog_incidents (
  id TEXT PRIMARY KEY,
  severity TEXT NOT NULL,
  category TEXT NOT NULL,
  summary TEXT NOT NULL,
  diagnostics JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS watchdog_incidents_ts ON watchdog_incidents(created_at DESC);

CREATE TABLE IF NOT EXISTS spatial_presence (
  org_id UUID NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  username TEXT NOT NULL,
  selected_block_id TEXT,
  cursor_json JSONB NOT NULL DEFAULT '[0,0,0]'::jsonb,
  note TEXT,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (org_id, user_id)
);
CREATE INDEX IF NOT EXISTS spatial_presence_org_ts ON spatial_presence(org_id, updated_at DESC);
