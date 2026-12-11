"""Job worker:  python -m app.worker     (run it as its own OS user; start several for concurrency).

Claims queued scans with SELECT ... FOR UPDATE SKIP LOCKED, re-checks scope, runs the engine,
then imports verified findings for the job owner."""
import logging
import time
from pathlib import Path

from sqlalchemy import func, insert, or_, select, update

from . import analytics, ingest, runner, scope
from .config import EngineSettings
from .db import engine
from .models import findings, scan_jobs, scope_entries

log = logging.getLogger("autopwn.worker")


def claim(conn):
    row = conn.execute(select(scan_jobs).where(scan_jobs.c.status == "queued")
                       .order_by(scan_jobs.c.created_at).limit(1).with_for_update(skip_locked=True)).mappings().first()
    if row:
        conn.execute(update(scan_jobs).where(scan_jobs.c.id == row["id"])
                     .values(status="running", started_at=func.now()))
    return dict(row) if row else None


def current_scope(conn):
    rows = conn.execute(select(scope_entries.c.pattern, scope_entries.c.excluded)).all()
    return [p for p, e in rows if not e], [p for p, e in rows if e]


def finish(job_id, **values):
    with engine().begin() as c:  # only a still-running job is updated, so a cancel is never overwritten
        c.execute(update(scan_jobs).where(scan_jobs.c.id == job_id, scan_jobs.c.status == "running")
                  .values(finished_at=func.now(), **values))


def import_findings(job, since: float, home: str) -> int:
    """Stage 5 in the console: one row per (owner, fingerprint). A re-import or the same
    issue from another source updates that row (sources and CVEs are merged)."""
    n = 0
    with engine().begin() as c:
        for f in ingest.load_findings(home, since):
            dup = c.execute(select(findings.c.id, findings.c.sources, findings.c.cves)
                            .where(findings.c.owner_id == job["owner_id"],
                                   or_(findings.c.fingerprint == f["fingerprint"],
                                       (findings.c.fingerprint.is_(None)
                                        & (findings.c.target == f["target"])
                                        & (findings.c.title == f["title"]))))).first()
            if dup:
                c.execute(update(findings).where(findings.c.id == dup.id).values(
                    fingerprint=f["fingerprint"],
                    sources=sorted(set(dup.sources or []) | set(f["sources"])),
                    cves=sorted(set(dup.cves or []) | set(f["cves"])),
                    updated_at=func.now()))
                continue
            c.execute(insert(findings).values(**f, owner_id=job["owner_id"],
                                              severity=analytics.classify(f["cvss"])))
            n += 1
    return n


def process(job, cfg: EngineSettings) -> None:
    target, goal = scope.normalize_target(job["target"]), scope.clean_goal(job["goal"])
    with engine().begin() as c:
        inc, exc = current_scope(c)
    if not target or not goal or not scope.in_scope(target, inc, exc):
        return finish(job["id"], status="failed", error="Target is not in the approved scope")
    Path(cfg.jobs_dir).mkdir(parents=True, exist_ok=True)
    argv = runner.build_argv(cfg.engine_bin, goal, target, job["domain"], job["dry_run"])
    env = runner.child_env(cfg.engine_home, cfg.passthrough)
    started = time.time()

    def cancelled() -> bool:
        with engine().begin() as c:
            return c.execute(select(scan_jobs.c.status).where(scan_jobs.c.id == job["id"])).scalar_one() == "cancelled"

    try:
        code, outcome = runner.run_engine(argv, env, Path(cfg.jobs_dir) / f"{job['id']}.log", cfg.job_timeout, cancelled)
    except FileNotFoundError:
        return finish(job["id"], status="failed", error="Engine binary not found. Check ENGINE_BIN.")
    if outcome == "cancelled":
        return
    if outcome == "timeout":
        return finish(job["id"], status="failed", error="Timed out")
    imported = import_findings(job, started, cfg.engine_home) if code == 0 and not job["dry_run"] else 0
    finish(job["id"], status="done" if code == 0 else "failed", exit_code=code, imported=imported,
           error=None if code == 0 else f"Engine exited with code {code}")


def main() -> None:
    logging.basicConfig(level=logging.INFO)
    cfg = EngineSettings()
    log.info("worker started, engine=%s", cfg.engine_bin)
    while True:
        try:
            with engine().begin() as c:
                job = claim(c)
            if job is None:
                time.sleep(2)
                continue
            log.info("job %s started", job["id"])
            process(job, cfg)
        except Exception:  # keep the worker alive; details stay in logs
            log.exception("worker error")
            time.sleep(5)


if __name__ == "__main__":
    main()
