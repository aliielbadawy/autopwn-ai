-- Additive migration for engine integration. Run as the DB owner after schema.sql:
--   psql -f schema_jobs.sql autopwn
CREATE TABLE scope_entries (
  id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  pattern    text NOT NULL CHECK (length(pattern) BETWEEN 1 AND 260),
  excluded   boolean NOT NULL DEFAULT false,
  created_by uuid NOT NULL REFERENCES users(id),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (pattern, excluded)
);
CREATE TABLE scan_jobs (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  owner_id      uuid NOT NULL REFERENCES users(id),
  target        text NOT NULL CHECK (length(target) BETWEEN 1 AND 253),
  goal          text NOT NULL CHECK (length(goal) BETWEEN 3 AND 600),
  domain        text NOT NULL CHECK (domain IN ('web','network','server','mobile')),
  dry_run       boolean NOT NULL DEFAULT false,
  status        text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','running','done','failed','cancelled')),
  authorized_at timestamptz NOT NULL,           -- the requester's explicit authorization ack
  exit_code     integer,
  error         text,
  imported      integer NOT NULL DEFAULT 0,
  created_at    timestamptz NOT NULL DEFAULT now(),
  started_at    timestamptz,
  finished_at   timestamptz
);
CREATE INDEX scan_jobs_status ON scan_jobs (status, created_at);
GRANT SELECT, INSERT, DELETE ON scope_entries TO autopwn_app;
GRANT SELECT, INSERT, UPDATE ON scan_jobs     TO autopwn_app;
