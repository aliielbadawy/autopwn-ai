"""Stage 4 - Greenbone / OpenVAS integration.

Two ways in:

  * import  - parse a report exported from Greenbone (GMP <report> XML) into
              Candidates. No connection needed.
  * scan    - drive a running gvmd over GMP (python-gvm, optional dependency):
              create a target for in-scope hosts, start a task with an allow-listed
              scan config, and later fetch and import its report.

Only scan configs that run with safe_checks enabled are allowed ("Full and fast"
by default), so OpenVAS never runs its denial-of-service or destructive NVTs.
Results for hosts outside scope are dropped on import.

Quality of Detection (QoD) decides how a result is verified in Stage 6:
    QoD >= 95  active remote check or authenticated package check -> direct
    QoD 70-94  banner/version-based                                 -> version
               (verified only when an independent source agrees)
    QoD <  70  left for a human (manual)
"""
from __future__ import annotations

import os
import xml.etree.ElementTree as ET
from collections.abc import Callable
from dataclasses import dataclass

from ..normalize import normalize_cves
from .model import Candidate

FULL_AND_FAST = "daba56c8-73ec-11df-a475-002264764cea"
OPENVAS_SCANNER = "08b69003-5fc2-4037-a479-93b440211c73"
ALL_IANA_TCP = "33d0cd82-57c6-11e1-8ed1-406186ea4fc5"
SAFE_CONFIGS = {FULL_AND_FAST: "Full and fast"}
DIRECT_QOD = 95
MIN_QOD = 70


def _text(el, path: str, default: str = "") -> str:
    found = el.find(path) if el is not None else None
    return (found.text or "").strip() if found is not None and found.text else default


def _vector(nvt) -> str:
    for sev in nvt.findall("severities/severity") if nvt is not None else []:
        v = _text(sev, "value")
        if v.startswith("CVSS:3") or v.startswith("CVSS:4"):
            return v
    tags = _text(nvt, "tags")
    for part in tags.split("|"):
        if part.startswith("cvss_base_vector=") and part.split("=", 1)[1].startswith("CVSS:3"):
            return part.split("=", 1)[1]
    return ""


def _port(text: str) -> tuple[int | None, str]:
    num, _, proto = (text or "").partition("/")
    return (int(num) if num.isdigit() else None), (proto or "tcp")


def parse_report(xml_text: str, *, min_qod: int = MIN_QOD) -> list[Candidate]:
    """GMP report XML (a <report>, a <get_reports_response>, or an export) ->
    Candidates. Log-level results (severity 0) are skipped."""
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as e:
        raise ValueError(f"not a Greenbone report: {e}") from e
    out: list[Candidate] = []
    for r in root.iter("result"):
        nvt = r.find("nvt")
        if nvt is None:
            continue
        try:
            severity = float(_text(r, "severity", "0") or 0)
        except ValueError:
            severity = 0.0
        if severity <= 0:
            continue
        try:
            qod = int(float(_text(r, "qod/value", "0") or 0))
        except ValueError:
            qod = 0
        if qod < min_qod:
            continue
        host_el = r.find("host")
        host = (host_el.text or "").strip() if host_el is not None and host_el.text else ""
        hostname = _text(host_el, "hostname") if host_el is not None else ""
        port, proto = _port(_text(r, "port"))
        cves = normalize_cves([ref.get("id", "") for ref in nvt.findall("refs/ref") if ref.get("type") == "cve"])
        oid = nvt.get("oid", "")
        name = _text(nvt, "name") or _text(r, "name") or oid
        method = "direct" if qod >= DIRECT_QOD else "version"
        solution = _text(nvt, "solution")
        description = _text(r, "description")
        out.append(Candidate(
            "known_vulnerability" if cves else "scanner_finding",
            host=host, param=str(port) if port else "", port=port, proto=proto,
            confidence=min(0.99, qod / 100.0), method=method, source="openvas", key=oid,
            title=name[:200], cves=cves, cvss=severity, cvss_vector=_vector(nvt),
            remediation=solution[:1000], description=description[:1000],
            references=[ref.get("id", "") for ref in nvt.findall("refs/ref") if ref.get("type") == "url"][:5],
            note=f"Greenbone NVT {oid} (QoD {qod}%)" + (f" on {hostname}" if hostname else ""),
            evidence_response=description[:800],
            vdata={"qod": qod, "oid": oid, "port": port},
            steps=[f"OpenVAS NVT {oid} reported severity {severity} with QoD {qod}%"]))
    return out


@dataclass
class GreenboneSettings:
    socket_path: str = "/run/gvmd/gvmd.sock"
    host: str = ""                       # TLS host instead of the unix socket
    port: int = 9390
    username_env: str = "GVM_USERNAME"
    password_env: str = "GVM_PASSWORD"
    scan_config: str = FULL_AND_FAST
    port_list: str = ALL_IANA_TCP
    scanner: str = OPENVAS_SCANNER


class GreenboneError(RuntimeError):
    pass


class GreenboneClient:
    """Minimal GMP client. `gmp_factory` returns a context manager yielding a
    python-gvm Gmp object (injected in tests)."""

    def __init__(self, settings: GreenboneSettings | None = None, *, gmp_factory: Callable | None = None):
        self.settings = settings or GreenboneSettings()
        if self.settings.scan_config not in SAFE_CONFIGS:
            raise GreenboneError(f"scan config {self.settings.scan_config} is not allow-listed "
                                 f"(allowed: {', '.join(f'{v} ({k})' for k, v in SAFE_CONFIGS.items())})")
        self._factory = gmp_factory or self._default_factory

    def _default_factory(self):
        try:
            from gvm.connections import TLSConnection, UnixSocketConnection
            from gvm.protocols.gmp import Gmp
            from gvm.transforms import EtreeCheckCommandTransform
        except ImportError as e:
            raise GreenboneError("python-gvm is not installed — pip install 'autopwn-ai[greenbone]'") from e
        s = self.settings
        conn = (TLSConnection(hostname=s.host, port=s.port) if s.host
                else UnixSocketConnection(path=s.socket_path))
        return Gmp(conn, transform=EtreeCheckCommandTransform())

    def _session(self):
        user, pw = os.environ.get(self.settings.username_env), os.environ.get(self.settings.password_env)
        if not user or not pw:
            raise GreenboneError(f"set {self.settings.username_env} and {self.settings.password_env} "
                                 "to the gvmd account to use")
        return self._factory(), user, pw

    def start_scan(self, hosts: list[str], name: str) -> dict:
        gmp_cm, user, pw = self._session()
        with gmp_cm as gmp:
            gmp.authenticate(user, pw)
            target = gmp.create_target(name=f"{name} target", hosts=hosts, port_list_id=self.settings.port_list)
            task = gmp.create_task(name=name, config_id=self.settings.scan_config,
                                   target_id=target.get("id"), scanner_id=self.settings.scanner)
            task_id = task.get("id")
            started = gmp.start_task(task_id)
            report_id = _text(started, "report_id")
        return {"task_id": task_id, "report_id": report_id, "hosts": hosts,
                "config": SAFE_CONFIGS[self.settings.scan_config]}

    def status(self, task_id: str) -> tuple[str, int, str]:
        """(status, progress %, last report id)."""
        gmp_cm, user, pw = self._session()
        with gmp_cm as gmp:
            gmp.authenticate(user, pw)
            resp = gmp.get_task(task_id)
        task = resp.find("task") if resp.tag != "task" else resp
        status = _text(task, "status", "Unknown")
        try:
            progress = int(float(_text(task, "progress", "0") or 0))
        except ValueError:
            progress = 0
        report = task.find("last_report/report") if task is not None else None
        if report is None and task is not None:
            report = task.find("current_report/report")
        return status, progress, (report.get("id", "") if report is not None else "")

    def report_xml(self, report_id: str) -> str:
        gmp_cm, user, pw = self._session()
        with gmp_cm as gmp:
            gmp.authenticate(user, pw)
            resp = gmp.get_report(report_id, details=True, ignore_pagination=True,
                                  filter_string=f"apply_overrides=1 min_qod={MIN_QOD} rows=-1 levels=hmlg")
        return ET.tostring(resp, encoding="unicode")
