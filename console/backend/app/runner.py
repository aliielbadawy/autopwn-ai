"""Starts the engine as a child process. argv is a list (never a shell string), the environment is an allowlist."""
import os
import re
import signal
import subprocess
import time
from pathlib import Path

SAFE_ENV = ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR")
ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")


def build_argv(engine: str, goal: str, target: str, domain: str, dry_run: bool) -> list[str]:
    argv = [engine, "run", goal, "-t", target, "--domain", domain, "--authorize"]
    if dry_run:
        argv.append("--no-llm")
    return argv


def child_env(engine_home: str, passthrough: list[str] | None = None) -> dict[str, str]:
    env = {k: os.environ[k] for k in SAFE_ENV if k in os.environ}
    env.update({k: os.environ[k] for k in (passthrough or []) if k in os.environ})
    env["AUTOPWN_HOME"] = engine_home
    return env


def _kill(p: subprocess.Popen) -> None:
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(p.pid, sig)
        except ProcessLookupError:
            return
        try:
            p.wait(timeout=5)
            return
        except subprocess.TimeoutExpired:
            continue


def run_engine(argv, env, log_path: Path, timeout: int, cancelled, poll: float = 2.0):
    """Returns (exit_code | None, outcome) where outcome is finished | cancelled | timeout."""
    with open(log_path, "wb") as log:
        p = subprocess.Popen(argv, env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                             start_new_session=True)
        start = time.monotonic()
        while True:
            try:
                return p.wait(timeout=poll), "finished"
            except subprocess.TimeoutExpired:
                pass
            if cancelled():
                _kill(p)
                return None, "cancelled"
            if time.monotonic() - start > timeout:
                _kill(p)
                return None, "timeout"


def tail_log(path: Path, n: int = 8000) -> str:
    try:
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            f.seek(max(0, f.tell() - n))
            return ANSI.sub("", f.read().decode("utf-8", "replace"))
    except FileNotFoundError:
        return ""
