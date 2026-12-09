-- Run as a DB owner/admin role:  psql -v app_password='...' -f schema.sql autopwn
CREATE TABLE users (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  email         text NOT NULL UNIQUE CHECK (email = lower(email) AND length(email) <= 254),
  password_hash text NOT NULL,
  role          text NOT NULL DEFAULT 'analyst' CHECK (role IN ('analyst','admin')),
  is_active     boolean NOT NULL DEFAULT true,
  created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE sessions (
  token_hash text PRIMARY KEY,
  user_id    uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE findings (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  owner_id    uuid NOT NULL REFERENCES users(id),
  target      text NOT NULL CHECK (length(target) BETWEEN 1 AND 255),
  title       text NOT NULL CHECK (length(title) BETWEEN 1 AND 200),
  category    text NOT NULL CHECK (category IN ('injection','xss','auth','misconfiguration','exposure','crypto','other')),
  cvss        numeric(3,1) NOT NULL CHECK (cvss BETWEEN 0 AND 10),
  severity    text NOT NULL CHECK (severity IN ('critical','high','medium','low','info')),
  status      text NOT NULL DEFAULT 'open' CHECK (status IN ('open','verified','fixed')),
  detection   text NOT NULL DEFAULT '',
  remediation text NOT NULL DEFAULT '',
  created_at  timestamptz NOT NULL DEFAULT now(),
  updated_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX findings_owner_created ON findings (owner_id, created_at DESC);
CREATE INDEX findings_severity ON findings (severity);

-- Least-privilege application role: no superuser, no DDL, no DROP, no user DELETE.
CREATE ROLE autopwn_app LOGIN PASSWORD :'app_password'
  NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO autopwn_app;
GRANT SELECT, INSERT, UPDATE         ON users    TO autopwn_app;
GRANT SELECT, INSERT, DELETE         ON sessions TO autopwn_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON findings TO autopwn_app;
