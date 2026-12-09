import logging
import os
from pathlib import Path
from datetime import datetime, timedelta, timezone
from typing import Annotated, NamedTuple
from uuid import UUID

import pandas as pd
from fastapi import APIRouter, Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import delete, func, insert, or_, select, update
from sqlalchemy.exc import IntegrityError

from . import analytics, reports
from .config import get_settings
from .db import get_conn
from .models import findings, sessions, users
from .schemas import (AdminUserIn, AdminUserPatch, Filters, FindingIn, FindingPatch, LoginIn)
from .security import (DUMMY_HASH, RateLimiter, hash_password, new_token, token_hash, verify_password)

log = logging.getLogger("autopwn")
limiter = RateLimiter()
COOKIE = "apw_session"
REPORT_ROWS = 2000

# Sort keys come from this hardcoded map. User input never names a column.
SORT = {"created_at": findings.c.created_at, "severity": findings.c.cvss, "cvss": findings.c.cvss,
        "title": findings.c.title, "target": findings.c.target, "status": findings.c.status,
        "category": findings.c.category}


class Actor(NamedTuple):
    id: UUID
    email: str
    role: str


def csrf_guard(request: Request) -> None:
    if request.method not in ("GET", "HEAD", "OPTIONS") and request.headers.get("x-requested-with") != "autopwn":
        raise HTTPException(403, "Forbidden")


def current_user(request: Request, conn=Depends(get_conn)) -> Actor:
    """Identity and role come only from the server-side session row, never from the request."""
    tok = request.cookies.get(COOKIE)
    if not tok:
        raise HTTPException(401, "Not signed in")
    row = conn.execute(
        select(users.c.id, users.c.email, users.c.role)
        .select_from(sessions.join(users, users.c.id == sessions.c.user_id))
        .where(sessions.c.token_hash == token_hash(tok), sessions.c.expires_at > func.now(),
               users.c.is_active.is_(True))).first()
    if not row:
        raise HTTPException(401, "Not signed in")
    return Actor(*row)


def require_admin(user: Actor = Depends(current_user)) -> Actor:
    if user.role != "admin":
        raise HTTPException(403, "Forbidden")
    return user


def write_limit(user: Actor = Depends(current_user)) -> None:
    if not limiter.hit(f"write:{user.id}", 60, 60):
        raise HTTPException(429, "Too many requests")


app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, dependencies=[Depends(csrf_guard)])
public = APIRouter(prefix="/api")
# Deny by default: every route on these routers requires a valid session (and admin for `admin`).
private = APIRouter(prefix="/api", dependencies=[Depends(current_user)])
admin = APIRouter(prefix="/api/admin", dependencies=[Depends(require_admin)])


@app.middleware("http")
async def headers(request: Request, call_next):
    r = await call_next(request)
    r.headers.update({
        "Content-Security-Policy": "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
        "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "X-Frame-Options": "DENY",
        "Strict-Transport-Security": "max-age=63072000; includeSubDomains", "Cache-Control": "no-store"})
    return r


@app.exception_handler(RequestValidationError)
async def bad_request(_: Request, __: RequestValidationError):
    return JSONResponse({"detail": "Invalid request"}, status_code=422)  # never echo input back


@app.exception_handler(Exception)
async def unhandled(_: Request, exc: Exception):
    log.exception("unhandled error", exc_info=exc)  # details stay in server logs
    return JSONResponse({"detail": "Internal server error"}, status_code=500)


# ---------- auth ----------
@public.post("/auth/login")
def login(body: LoginIn, request: Request, response: Response, conn=Depends(get_conn)):
    email = body.email.lower()
    ip = request.client.host if request.client else "unknown"
    if not (limiter.hit(f"login:ip:{ip}", 10, 60) and limiter.hit(f"login:email:{email}", 5, 60)):
        raise HTTPException(429, "Too many attempts. Try again later.")
    row = conn.execute(select(users).where(users.c.email == email)).mappings().first()
    ok = verify_password(row["password_hash"] if row else DUMMY_HASH, body.password)
    if not (row and ok and row["is_active"]):
        raise HTTPException(401, "Invalid credentials")
    s = get_settings()
    token, digest = new_token()
    conn.execute(delete(sessions).where(sessions.c.user_id == row["id"], sessions.c.expires_at < func.now()))
    conn.execute(insert(sessions).values(token_hash=digest, user_id=row["id"],
                                         expires_at=datetime.now(timezone.utc) + timedelta(seconds=s.session_ttl)))
    response.set_cookie(COOKIE, token, max_age=s.session_ttl, httponly=True, secure=s.cookie_secure,
                        samesite="strict", path="/")
    return {"id": str(row["id"]), "email": row["email"], "role": row["role"]}


@private.post("/auth/logout", status_code=204)
def logout(request: Request, conn=Depends(get_conn)):
    conn.execute(delete(sessions).where(sessions.c.token_hash == token_hash(request.cookies[COOKIE])))
    r = Response(status_code=204)
    r.delete_cookie(COOKIE, path="/")
    return r


@private.get("/me")
def me(user: Actor = Depends(current_user)):
    return {"id": str(user.id), "email": user.email, "role": user.role}


# ---------- findings ----------
def scoped(stmt, user: Actor):
    """Object-level ownership: analysts only ever match their own rows; admins match all."""
    return stmt if user.role == "admin" else stmt.where(findings.c.owner_id == user.id)


def filtered(stmt, user: Actor, f: Filters):
    stmt = scoped(stmt, user)
    if f.severity:
        stmt = stmt.where(findings.c.severity.in_(f.severity))
    if f.status:
        stmt = stmt.where(findings.c.status == f.status)
    if f.category:
        stmt = stmt.where(findings.c.category == f.category)
    if f.q:
        needle = f.q.lower()  # autoescape neutralises % and _ inside the bound value
        stmt = stmt.where(or_(func.lower(findings.c.title).contains(needle, autoescape=True),
                              func.lower(findings.c.target).contains(needle, autoescape=True)))
    return stmt


COLS = [findings.c.id, findings.c.target, findings.c.title, findings.c.category, findings.c.cvss,
        findings.c.severity, findings.c.status, findings.c.detection, findings.c.remediation,
        findings.c.created_at, findings.c.updated_at, users.c.email.label("owner_email")]
BASE = select(*COLS).select_from(findings.join(users, users.c.id == findings.c.owner_id))


def ser(r) -> dict:
    d = dict(r)
    d.update(id=str(d["id"]), cvss=float(d["cvss"]),
             created_at=d["created_at"].isoformat(), updated_at=d["updated_at"].isoformat())
    return d


def load_df(conn, user: Actor, f: Filters, limit: int | None = None) -> pd.DataFrame:
    stmt = filtered(BASE, user, f).order_by(SORT[f.sort].desc() if f.order == "desc" else SORT[f.sort].asc())
    if limit:
        stmt = stmt.limit(limit)
    return pd.read_sql(stmt, conn)


@private.get("/findings")
def list_findings(f: Annotated[Filters, Query()], user: Actor = Depends(current_user), conn=Depends(get_conn)):
    col = SORT[f.sort]
    stmt = filtered(BASE, user, f).order_by(col.desc() if f.order == "desc" else col.asc(), findings.c.id)
    total = conn.execute(select(func.count()).select_from(filtered(BASE, user, f).subquery())).scalar_one()
    rows = conn.execute(stmt.limit(f.limit).offset(f.offset)).mappings().all()
    return {"total": total, "items": [ser(r) for r in rows]}


@private.post("/findings", status_code=201, dependencies=[Depends(write_limit)])
def create_finding(body: FindingIn, user: Actor = Depends(current_user), conn=Depends(get_conn)):
    fid = conn.execute(insert(findings).values(
        **body.model_dump(), owner_id=user.id, severity=analytics.classify(body.cvss)
    ).returning(findings.c.id)).scalar_one()
    return ser(conn.execute(BASE.where(findings.c.id == fid)).mappings().one())


@private.patch("/findings/{fid}", dependencies=[Depends(write_limit)])
def update_finding(fid: UUID, body: FindingPatch, user: Actor = Depends(current_user), conn=Depends(get_conn)):
    data = body.model_dump(exclude_unset=True)
    if not data:
        raise HTTPException(400, "Nothing to update")
    if "cvss" in data and data["cvss"] is not None:
        data["severity"] = analytics.classify(data["cvss"])
    done = conn.execute(scoped(update(findings).where(findings.c.id == fid), user)
                        .values(**data, updated_at=func.now()).returning(findings.c.id)).first()
    if not done:
        raise HTTPException(404, "Not found")  # same answer for missing and not-yours
    return ser(conn.execute(BASE.where(findings.c.id == fid)).mappings().one())


@private.delete("/findings/{fid}", status_code=204, dependencies=[Depends(write_limit)])
def delete_finding(fid: UUID, user: Actor = Depends(current_user), conn=Depends(get_conn)):
    done = conn.execute(scoped(delete(findings).where(findings.c.id == fid), user)
                        .returning(findings.c.id)).first()
    if not done:
        raise HTTPException(404, "Not found")


# ---------- dashboard + report ----------
@private.get("/dashboard")
def dashboard(f: Annotated[Filters, Query()], user: Actor = Depends(current_user), conn=Depends(get_conn)):
    return analytics.summarize(load_df(conn, user, f))


@private.get("/report.pdf")
def report(f: Annotated[Filters, Query()], user: Actor = Depends(current_user), conn=Depends(get_conn)):
    if not limiter.hit(f"report:{user.id}", 10, 60):
        raise HTTPException(429, "Too many requests")
    df = load_df(conn, user, f, limit=REPORT_ROWS)
    pdf = reports.build_pdf(df, analytics.summarize(df), user.email)
    return Response(pdf, media_type="application/pdf",
                    headers={"Content-Disposition": 'attachment; filename="autopwn-report.pdf"'})


# ---------- admin ----------
USER_COLS = [users.c.id, users.c.email, users.c.role, users.c.is_active, users.c.created_at]


@admin.get("/users")
def list_users(conn=Depends(get_conn)):
    rows = conn.execute(select(*USER_COLS).order_by(users.c.created_at)).mappings().all()
    return [{**r, "id": str(r["id"]), "created_at": r["created_at"].isoformat()} for r in rows]


@admin.post("/users", status_code=201, dependencies=[Depends(write_limit)])
def create_user(body: AdminUserIn, conn=Depends(get_conn)):
    try:
        with conn.begin_nested():
            uid = conn.execute(insert(users).values(
                email=body.email.lower(), password_hash=hash_password(body.password), role=body.role,
                is_active=True).returning(users.c.id)).scalar_one()
    except IntegrityError:
        raise HTTPException(409, "Could not create user")
    return {"id": str(uid), "email": body.email.lower(), "role": body.role, "is_active": True}


@admin.patch("/users/{uid}", dependencies=[Depends(write_limit)])
def patch_user(uid: UUID, body: AdminUserPatch, actor: Actor = Depends(require_admin), conn=Depends(get_conn)):
    data = body.model_dump(exclude_unset=True)
    if not data:
        raise HTTPException(400, "Nothing to update")
    if uid == actor.id and (data.get("role", "admin") != "admin" or data.get("is_active", True) is False):
        raise HTTPException(400, "You cannot demote or deactivate yourself")
    if not conn.execute(update(users).where(users.c.id == uid).values(**data).returning(users.c.id)).first():
        raise HTTPException(404, "Not found")
    if data.get("is_active") is False:
        conn.execute(delete(sessions).where(sessions.c.user_id == uid))  # sign them out everywhere
    return {"ok": True}


# ---------- scans: orders to the engine (executed by app.worker, never by this process) ----------
from . import scope as scopelib  # noqa: E402
from .models import scan_jobs, scope_entries  # noqa: E402
from .runner import tail_log  # noqa: E402
from .schemas import JobIn, ScopeIn  # noqa: E402

JOB_COLS = [scan_jobs.c.id, scan_jobs.c.owner_id, scan_jobs.c.target, scan_jobs.c.goal, scan_jobs.c.domain,
            scan_jobs.c.dry_run, scan_jobs.c.status, scan_jobs.c.exit_code, scan_jobs.c.error,
            scan_jobs.c.imported, scan_jobs.c.created_at, scan_jobs.c.started_at, scan_jobs.c.finished_at]
MAX_ACTIVE_PER_USER = 3


def job_scoped(stmt, user: Actor):
    return stmt if user.role == "admin" else stmt.where(scan_jobs.c.owner_id == user.id)


def ser_job(r) -> dict:
    d = dict(r)
    for k in ("id", "owner_id"):
        d[k] = str(d[k])
    for k in ("created_at", "started_at", "finished_at"):
        d[k] = d[k].isoformat() if d[k] else None
    return d


def load_scope(conn):
    rows = conn.execute(select(scope_entries.c.pattern, scope_entries.c.excluded)).all()
    return [p for p, e in rows if not e], [p for p, e in rows if e]


@private.get("/scope")
def get_scope(conn=Depends(get_conn)):
    rows = conn.execute(select(scope_entries.c.id, scope_entries.c.pattern, scope_entries.c.excluded)
                        .order_by(scope_entries.c.excluded, scope_entries.c.pattern)).mappings().all()
    return [{**r, "id": str(r["id"])} for r in rows]


@admin.post("/scope", status_code=201, dependencies=[Depends(write_limit)])
def add_scope(body: ScopeIn, actor: Actor = Depends(require_admin), conn=Depends(get_conn)):
    pat = scopelib.normalize_pattern(body.pattern)
    if not pat:
        raise HTTPException(422, "Invalid request")
    try:
        with conn.begin_nested():
            conn.execute(insert(scope_entries).values(pattern=pat, excluded=body.excluded, created_by=actor.id))
    except IntegrityError:
        raise HTTPException(409, "Already exists")
    return {"pattern": pat, "excluded": body.excluded}


@admin.delete("/scope/{sid}", status_code=204, dependencies=[Depends(write_limit)])
def delete_scope(sid: UUID, conn=Depends(get_conn)):
    if not conn.execute(delete(scope_entries).where(scope_entries.c.id == sid).returning(scope_entries.c.id)).first():
        raise HTTPException(404, "Not found")


@private.post("/jobs", status_code=201, dependencies=[Depends(write_limit)])
def create_job(body: JobIn, user: Actor = Depends(current_user), conn=Depends(get_conn)):
    target, goal = scopelib.normalize_target(body.target), scopelib.clean_goal(body.goal)
    if not target or not goal:
        raise HTTPException(422, "Invalid request")
    inc, exc = load_scope(conn)
    if not scopelib.in_scope(target, inc, exc):
        raise HTTPException(403, "Target is not in the approved scope")
    active = conn.execute(select(func.count()).select_from(scan_jobs).where(
        scan_jobs.c.owner_id == user.id, scan_jobs.c.status.in_(["queued", "running"]))).scalar_one()
    if active >= MAX_ACTIVE_PER_USER:
        raise HTTPException(429, "Too many active scans")
    jid = conn.execute(insert(scan_jobs).values(
        owner_id=user.id, target=target, goal=goal, domain=body.domain, dry_run=body.dry_run,
        status="queued", authorized_at=func.now()).returning(scan_jobs.c.id)).scalar_one()
    return ser_job(conn.execute(select(*JOB_COLS).where(scan_jobs.c.id == jid)).mappings().one())


@private.get("/jobs")
def list_jobs(user: Actor = Depends(current_user), conn=Depends(get_conn)):
    rows = conn.execute(job_scoped(select(*JOB_COLS), user).order_by(scan_jobs.c.created_at.desc()).limit(50)).mappings().all()
    return [ser_job(r) for r in rows]


@private.get("/jobs/{jid}")
def get_job(jid: UUID, user: Actor = Depends(current_user), conn=Depends(get_conn)):
    row = conn.execute(job_scoped(select(*JOB_COLS).where(scan_jobs.c.id == jid), user)).mappings().first()
    if not row:
        raise HTTPException(404, "Not found")
    # The log path is built from the validated UUID only, never from stored text.
    return {**ser_job(row), "log": tail_log(Path(get_engine_jobs_dir()) / f"{jid}.log")}


@private.post("/jobs/{jid}/cancel", dependencies=[Depends(write_limit)])
def cancel_job(jid: UUID, user: Actor = Depends(current_user), conn=Depends(get_conn)):
    done = conn.execute(job_scoped(update(scan_jobs).where(scan_jobs.c.id == jid,
                                                           scan_jobs.c.status.in_(["queued", "running"])), user)
                        .values(status="cancelled", finished_at=func.now()).returning(scan_jobs.c.id)).first()
    if not done:
        raise HTTPException(404, "Not found")
    return {"ok": True}


def get_engine_jobs_dir() -> str:
    return os.getenv("JOBS_DIR", "./jobs")


app.include_router(public)
app.include_router(private)
app.include_router(admin)

_dist = os.path.join(os.path.dirname(__file__), "..", "..", "frontend", "dist")
if os.path.isdir(_dist):
    app.mount("/", StaticFiles(directory=_dist, html=True), name="web")
