"""Turns the engine's JSON report(s) into console findings.

The engine's report schema is not pinned here: field names are looked up under several common
aliases. Run one real scan and compare a report in $ENGINE_HOME/**/reports/ with ALIASES below."""
import json
from pathlib import Path

LIST_KEYS = ("findings", "verified_findings", "vulnerabilities", "results")
ALIASES = {
    "title": ("title", "name", "summary"),
    "target": ("target", "url", "host", "asset", "endpoint"),
    "category": ("category", "type", "class", "cwe_name"),
    "detection": ("detection", "detect", "detection_guidance"),
    "remediation": ("remediation", "fix", "recommendation", "mitigation"),
}
SEV_TO_CVSS = {"critical": 9.5, "high": 8.0, "medium": 5.5, "low": 2.5, "info": 0.0, "informational": 0.0}
CATEGORY_HINTS = [("injection", ("sql", "inject", "command", "ldap", "xxe")), ("xss", ("xss", "cross-site", "dom")),
                  ("auth", ("auth", "session", "password", "login", "idor", "access control", "jwt")),
                  ("crypto", ("tls", "ssl", "crypto", "cipher", "certificate")),
                  ("exposure", ("exposure", "disclosure", "secret", "leak", "source map", "backup")),
                  ("misconfiguration", ("header", "misconfig", "cors", "cookie", "csp", "default"))]
MAX_BYTES = 10_000_000


def _pick(d: dict, field: str) -> str:
    for k in ALIASES[field]:
        v = d.get(k)
        if isinstance(v, (str, int, float)) and str(v).strip():
            return str(v).strip()
    return ""


def _category(d: dict, title: str) -> str:
    text = (_pick(d, "category") + " " + title).lower()
    return next((c for c, keys in CATEGORY_HINTS if any(k in text for k in keys)), "other")


def _cvss(d: dict) -> float:
    v = d.get("cvss", d.get("cvss_score", d.get("score")))
    if isinstance(v, dict):
        v = v.get("score", v.get("base_score"))
    try:
        return max(0.0, min(10.0, round(float(v), 1)))
    except (TypeError, ValueError):
        return SEV_TO_CVSS.get(str(d.get("severity", "")).strip().lower(), 0.0)


def parse_findings(obj) -> list[dict]:
    items = obj if isinstance(obj, list) else next((obj[k] for k in LIST_KEYS if isinstance(obj.get(k), list)), []) \
        if isinstance(obj, dict) else []
    out = []
    for d in items:
        if not isinstance(d, dict) or not _pick(d, "title"):
            continue
        title = _pick(d, "title")
        out.append({"title": title[:200], "target": (_pick(d, "target") or "unknown")[:255],
                    "category": _category(d, title), "cvss": _cvss(d),
                    "status": "fixed" if str(d.get("status", "")).lower() == "fixed" else "verified",
                    "detection": _pick(d, "detection")[:4000], "remediation": _pick(d, "remediation")[:4000]})
    return out


def find_reports(home: str, since: float, limit: int = 20) -> list[Path]:
    files = [p for p in Path(home).rglob("reports/*.json")
             if p.is_file() and p.stat().st_mtime >= since - 1 and p.stat().st_size <= MAX_BYTES]
    return sorted(files, key=lambda p: p.stat().st_mtime, reverse=True)[:limit]


def load_findings(home: str, since: float) -> list[dict]:
    seen, out = set(), []
    for p in find_reports(home, since):
        try:
            for f in parse_findings(json.loads(p.read_text("utf-8"))):
                key = (f["target"], f["title"])
                if key not in seen:
                    seen.add(key)
                    out.append(f)
        except (OSError, ValueError):
            continue
    return out
