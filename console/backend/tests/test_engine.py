import json, os, stat, sys, textwrap, time
from pathlib import Path

import pytest

from app import ingest, runner, scope


def test_target_validation():
    assert scope.normalize_target("Juice.Company.LAB ") == "juice.company.lab"
    assert scope.normalize_target("10.20.0.7") == "10.20.0.7"
    assert scope.normalize_target("10.20.0.9/24") == "10.20.0.0/24"
    for bad in ["-oX /tmp/x", "a.lab; rm -rf /", "http://a.lab", "a b", "$(id).lab", "", "a..lab"]:
        assert scope.normalize_target(bad) is None


def test_scope_policy():
    inc, exc = ["juice.company.lab", "*.staging.company.lab", "10.20.0.0/24"], ["admin.staging.company.lab", "10.20.0.1"]
    ok = lambda t: scope.in_scope(t, inc, exc)
    assert ok("juice.company.lab") and ok("api.staging.company.lab") and ok("staging.company.lab") and ok("10.20.0.37")
    assert not ok("admin.staging.company.lab") and not ok("10.20.0.1") and not ok("example.com") and not ok("10.21.0.5")
    assert not ok("10.20.0.0/24")          # CIDR that contains an excluded host
    assert ok("10.20.0.32/28") and not scope.in_scope("a.lab", [], [])   # deny by default


def test_goal_validation():
    assert scope.clean_goal("  map   juice.company.lab ") == "map juice.company.lab"
    for bad in ["--authorize", "-t x", "hi", "a\x00b goal", "x" * 601]:
        assert scope.clean_goal(bad) is None


def test_argv_has_no_shell_and_env_is_scrubbed(monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "postgresql://secret")
    monkeypatch.setenv("PATH", "/usr/bin")
    argv = runner.build_argv("autopwnai", "map x; rm -rf /", "a.lab", "web", True)
    assert argv == ["autopwnai", "run", "map x; rm -rf /", "-t", "a.lab", "--domain", "web", "--authorize", "--no-llm"]
    env = runner.child_env("/srv/engine")
    assert "DATABASE_URL" not in env and env["AUTOPWN_HOME"] == "/srv/engine"


def fake_engine(tmp: Path, body: str) -> str:
    p = tmp / "fake-autopwnai"
    p.write_text(f"#!{sys.executable}\n" + textwrap.dedent(body))
    p.chmod(p.stat().st_mode | stat.S_IEXEC)
    return str(p)


def test_run_report_and_ingest(tmp_path):
    home = tmp_path / "home"
    eng = fake_engine(tmp_path, f"""
        import json, os, sys
        assert "DATABASE_URL" not in os.environ
        d = os.path.join({str(home)!r}, "runs", "r1", "reports"); os.makedirs(d)
        json.dump({{"findings": [{{"name": "Reflected XSS in /search", "url": "juice.company.lab", "severity": "high",
                   "fix": "Encode output", "detection": "WAF rule"}},
                  {{"title": "Missing security headers", "host": "juice.company.lab", "cvss": 5.3}}]}},
                  open(os.path.join(d, "report.json"), "w"))
        print("\\x1b[32mok\\x1b[0m", sys.argv[1:])
    """)
    t0 = time.time()
    env = runner.child_env(str(home))
    code, outcome = runner.run_engine(runner.build_argv(eng, "g o a l", "juice.company.lab", "web", False), env,
                                      tmp_path / "j.log", 30, lambda: False, poll=0.2)
    assert (code, outcome) == (0, "finished")
    assert "\x1b" not in runner.tail_log(tmp_path / "j.log") and "juice.company.lab" in runner.tail_log(tmp_path / "j.log")
    fs = ingest.load_findings(str(home), t0)
    assert {f["title"] for f in fs} == {"Reflected XSS in /search", "Missing security headers"}
    xss = next(f for f in fs if f["title"].startswith("Reflected"))
    assert (xss["category"], xss["cvss"], xss["status"], xss["remediation"]) == ("xss", 8.0, "verified", "Encode output")


def test_timeout_and_cancel(tmp_path):
    eng = fake_engine(tmp_path, "import time\ntime.sleep(60)\n")
    argv = [eng]
    t = time.time()
    assert runner.run_engine(argv, {}, tmp_path / "a.log", 1, lambda: False, poll=0.2) == (None, "timeout")
    assert runner.run_engine(argv, {}, tmp_path / "b.log", 60, lambda: True, poll=0.2) == (None, "cancelled")
    assert time.time() - t < 20
