# Autopwn-AI Console

React + FastAPI + Pandas + ReportLab dashboard for Autopwn-AI findings. Analysts manage their own findings; admins see and edit everything and manage users.

## Run

```bash
createdb autopwn && psql -v app_password='CHANGE_ME' -f backend/schema.sql autopwn
cd backend && python -m venv .venv && . .venv/bin/activate && pip install -r requirements.txt
export DATABASE_URL='postgresql+psycopg://autopwn_app:CHANGE_ME@localhost/autopwn'
export COOKIE_SECURE=false            # local http only; leave unset behind HTTPS
python -m app.cli create-admin you@example.com
uvicorn app.main:app --port 8000      # serves frontend/dist if built
cd ../frontend && npm install && npm run dev      # dev, proxies /api
pytest backend/tests                  # core tests
```
Production: `npm run build`, serve everything from one HTTPS origin, run behind a proxy that sets the real client IP (the login rate limiter keys on it), and use Redis for the limiter when running more than one worker.

## Rule map

| Rule | Where |
|---|---|
| Bound parameters only, no SQL strings | `models.py` + SQLAlchemy Core builders in `main.py` |
| Sort and filter allowlists | `SORT` map in `main.py`; `Literal` types in `schemas.py` |
| Least-privilege DB role | bottom of `schema.sql` (no DDL, no user DELETE) |
| Deny by default | `private` / `admin` routers carry the auth dependency |
| No mass assignment | `extra="forbid"` schemas; owner and severity set server-side |
| Server-sourced identity | `current_user` reads the session row, not the request |
| IDOR | `scoped()` on every read, update and delete; 404 on miss |
| Cookies | HttpOnly, Secure, SameSite=Strict; no web storage in the UI |
| Errors, rate limits | generic handlers; limits on login, writes, reports |
| XSS | React escaping, no raw HTML; report text is escaped; strict CSP |

## Engine integration (send orders to Autopwn-AI)

The console never runs scanners itself. A scan request becomes a row in `scan_jobs`; a separate **worker process** claims it and runs
`autopwnai run "<goal>" -t <target> --domain <domain> --authorize` (add `--no-llm` for a dry run). When the engine exits with code 0,
the worker reads the JSON reports it wrote under `ENGINE_HOME` and imports verified findings for the person who ordered the scan.

Guards, in order: session and role, explicit authorization checkbox (stored with the job), admin-defined scope in the console
(deny by default; exclusions win; a CIDR that overlaps an exclusion is refused), strict target and goal validation, per-user queue
and rate limits, a scope re-check by the worker, then the engine's own scope gate. The engine is started with an argv list (no shell)
and an allowlisted environment, so `DATABASE_URL` never reaches it. Jobs have a timeout and can be cancelled (the process group is killed).

### Setup

```bash
# 1. Install the engine and give it its own home
curl -fsSL https://raw.githubusercontent.com/AshrafMostafaNmap/autopwn-ai/main/install.sh -o install.sh && less install.sh && sh install.sh
export ENGINE_HOME=/srv/autopwn-home && mkdir -p "$ENGINE_HOME" /srv/autopwn-jobs
AUTOPWN_HOME="$ENGINE_HOME" autopwnai setup          # provider key, model; stored encrypted in ENGINE_HOME
AUTOPWN_HOME="$ENGINE_HOME" autopwnai doctor         # model ready?

# 2. Add the job tables (after schema.sql)
psql -f backend/schema_jobs.sql autopwn

# 3. Run three processes (copy backend/.env.example, export it first)
uvicorn app.main:app --port 8000          # API (+ built UI)
python -m app.worker                      # scan worker; start more for concurrency
cd ../frontend && npm run dev             # or `npm run build` and let uvicorn serve dist/
```

### First end-to-end check

1. Sign in as admin, open **Scope**, add a lab target you own (for example `juice.company.lab`).
2. Open **Scans**, enter that target, tick **Dry run**, tick the authorization box, **Queue scan**. The log should show the engine assembling without model calls.
3. Repeat without dry run. Verified findings appear on **Findings** with status `verified`.

### One thing to verify

`ingest.py` finds report fields by common aliases (`title/name`, `url/host`, `cvss`, `severity`, `fix/remediation`, ...) because the engine's JSON schema was not
available when this was written. After your first real scan, open one `reports/*.json` and, if a field is missed, add its name to `ALIASES` in `backend/app/ingest.py`.
Run the worker as its own OS user so a compromised console process cannot read the engine's keys.
