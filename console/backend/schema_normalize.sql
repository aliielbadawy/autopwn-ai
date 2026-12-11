-- Stage 5 (normalization & dedup) for the console. Additive migration; run as the DB owner
-- after schema.sql and schema_jobs.sql:   psql -f schema_normalize.sql autopwn
--
-- Each finding carries the engine's stable fingerprint (canonical asset + CVE set or issue),
-- so re-imports and multi-source results update one row instead of adding duplicates.
ALTER TABLE findings ADD COLUMN fingerprint text CHECK (fingerprint ~ '^[0-9a-f]{16,64}$');
ALTER TABLE findings ADD COLUMN cves        text[] NOT NULL DEFAULT '{}';
ALTER TABLE findings ADD COLUMN cpe         text   NOT NULL DEFAULT '' CHECK (length(cpe) <= 255);
ALTER TABLE findings ADD COLUMN sources     text[] NOT NULL DEFAULT '{}';
CREATE UNIQUE INDEX findings_owner_fingerprint ON findings (owner_id, fingerprint) WHERE fingerprint IS NOT NULL;
CREATE INDEX findings_cves ON findings USING gin (cves);
