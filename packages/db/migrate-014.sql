-- Migration 014: Preserve SIEM hash-chain immutability across user/org deletion.
-- Foreign keys with ON DELETE SET NULL in migrate-013 mutated historical
-- siem_events rows when users were removed, invalidating SHA-256 chain verification.
ALTER TABLE IF EXISTS siem_events DROP CONSTRAINT IF EXISTS siem_events_org_id_fkey;
ALTER TABLE IF EXISTS siem_events DROP CONSTRAINT IF EXISTS siem_events_user_id_fkey;
