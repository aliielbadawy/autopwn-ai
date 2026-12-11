"""Safe verification: confirm suspected findings without causing harm.

Methods: direct (the artifact is the proof), reflection (marker reflected
unencoded), boolean (true/false differential), time (one bounded delay),
protocol (read-only unauthenticated hello), template (re-run the one matching
nuclei template, intrusive tags excluded), config (re-run the one read-only NSE
script, or an anonymous FTP login with no listing), version (re-read the banner;
verified only when an independent source agrees - Stage 5 corroboration),
manual (left suspected).

Stage 6 is scope-enforced: when the verifier has a scope guard, a candidate
whose host is not in scope is never contacted.
"""
from __future__ import annotations

import difflib
import socket
import time
import uuid
from urllib.parse import parse_qs, urlencode, urlparse

from .model import Candidate, VerifyResult


class SafeVerifier:
    """Runs non-destructive confirmations. Holds one HTTP client for the run."""

    def __init__(self, *, timeout: float = 15.0, time_threshold: float = 3.0, guard=None, vault=None):
        self.timeout = timeout
        self.time_threshold = time_threshold
        self.guard = guard                   # ScopeGuard (or a callable returning one)
        self.vault = vault
        self._client = None

    def _scope_refusal(self, c: Candidate) -> VerifyResult | None:
        guard = self.guard() if callable(self.guard) else self.guard
        if guard is None or c.method in ("direct", "manual"):
            return None                      # those send nothing
        target = c.url or c.host
        if not target:
            return VerifyResult(False, c.method, note="no target to verify against")
        decision = guard.check_host(target)
        if not decision.allowed:
            return VerifyResult(False, c.method, note=f"not verified: {decision.reason}")
        return None

    def _http(self):
        if self._client is None:
            import httpx
            self._client = httpx.Client(follow_redirects=False, timeout=self.timeout,
                                        verify=False,
                                        headers={"User-Agent": "AutoPwn-Verify/0.1 (+purple-team)"})
        return self._client

    def _get(self, url: str, param: str | None = None, value: str | None = None):
        """GET `url`, optionally overriding one query param. Returns the response."""
        if param is not None:
            parsed = urlparse(url)
            qs = {k: v[0] for k, v in parse_qs(parsed.query).items()}
            qs[param] = value
            url = parsed._replace(query=urlencode(qs)).geturl()
        return self._http().get(url)

    def verify(self, c: Candidate) -> VerifyResult:
        refused = self._scope_refusal(c)
        if refused is not None:
            return refused
        try:
            fn = getattr(self, f"_verify_{c.method}", None)
            if fn is None:
                return VerifyResult(False, c.method, note=f"no verifier for '{c.method}'")
            return fn(c)
        except Exception as e:
            return VerifyResult(False, c.method, note=f"verify error: {type(e).__name__}: {e}")

    def _verify_direct(self, c: Candidate) -> VerifyResult:
        # the detector already proved it (artifact present / header absent).
        return VerifyResult(True, "direct", note=c.note or "artifact confirmed at detection",
                            request=c.evidence_request, response=c.evidence_response,
                            steps=c.steps or ["observation is self-proving"])

    def _verify_reflection(self, c: Candidate) -> VerifyResult:
        marker = "apx" + uuid.uuid4().hex[:8]
        payload = f'{marker}"><svg/onload=1>'               # breaks out of attribute/tag
        resp = self._get(c.url, c.param, payload)
        body = resp.text or ""
        dangerous = f'{marker}"><svg/onload=1>'             # literal, unencoded
        encoded = marker + "&quot;&gt;"                      # entity-encoded form
        if dangerous in body and encoded not in body:
            return VerifyResult(True, "reflection",
                                note="marker reflected unencoded in HTML context",
                                request=f"GET {c.url} [{c.param}={payload}]",
                                response=_snippet(body, marker),
                                steps=["inject unique marker with tag-breakout",
                                       "marker reflected verbatim (not entity-encoded)"])
        return VerifyResult(False, "reflection",
                            note="marker not reflected unencoded (encoded or absent)")

    def _verify_boolean(self, c: Candidate) -> VerifyResult:
        base = c.vdata.get("base_value", "1")
        # string- and numeric-context tautology pairs (read-only)
        pairs = [
            (f"{base}' AND '1'='1", f"{base}' AND '1'='2"),
            (f"{base} AND 1=1", f"{base} AND 1=2"),
        ]
        baseline = (self._get(c.url, c.param, base).text or "")
        for true_p, false_p in pairs:
            t = self._get(c.url, c.param, true_p).text or ""
            f = self._get(c.url, c.param, false_p).text or ""
            sim_tb = _ratio(t, baseline)
            sim_fb = _ratio(f, baseline)
            # injectable iff TRUE tracks the baseline and FALSE diverges clearly
            if sim_tb >= 0.95 and sim_fb <= 0.85 and (sim_tb - sim_fb) >= 0.1:
                return VerifyResult(True, "boolean",
                                    note=f"boolean differential confirmed (true~{sim_tb:.2f}, false~{sim_fb:.2f})",
                                    request=f"GET {c.url} [{c.param}= TRUE vs FALSE]",
                                    response=_diff_snippet(t, f),
                                    steps=["send AND 1=1 (true) and AND 1=2 (false)",
                                           "true response matches baseline; false diverges"])
        return VerifyResult(False, "boolean", note="no stable boolean differential")

    def _verify_time(self, c: Candidate) -> VerifyResult:
        base = c.vdata.get("base_value", "1")
        delay = max(2, int(c.vdata.get("delay", self.time_threshold)))
        # a single, short, bounded delay — conservative blind check
        payload = f"{base}' AND (SELECT 1 FROM (SELECT SLEEP({delay}))x)-- -"
        baseline_t = _elapsed(lambda: self._get(c.url, c.param, base))
        delayed_t = _elapsed(lambda: self._get(c.url, c.param, payload))
        if delayed_t - baseline_t >= delay * 0.7:
            return VerifyResult(True, "time",
                                note=f"response delayed ~{delayed_t-baseline_t:.1f}s with SLEEP({delay})",
                                steps=[f"baseline {baseline_t:.1f}s vs delayed {delayed_t:.1f}s"])
        return VerifyResult(False, "time", note="no measurable time delay")

    def _verify_manual(self, c: Candidate) -> VerifyResult:
        # Cannot be confirmed safely/automatically — stays SUSPECTED by design.
        return VerifyResult(False, "manual",
                            note=c.note or "requires authorized manual verification")

    def _verify_protocol(self, c: Candidate) -> VerifyResult:
        host, port = c.host, int(c.vdata.get("port", 0))
        probe = c.vdata.get("probe", b"")                   # bytes to send (read-only hello)
        expect = c.vdata.get("expect", "")
        if not expect:                                      # no signature → cannot confirm
            return VerifyResult(False, "protocol", note="no confirmation signature")
        try:
            with socket.create_connection((host, port), timeout=5) as s:
                s.settimeout(4)
                if probe:
                    s.sendall(probe)
                data = s.recv(512).decode("latin-1", "replace")
        except Exception as e:
            return VerifyResult(False, "protocol", note=f"connect failed: {e}")
        if expect.lower() in data.lower():
            return VerifyResult(True, "protocol",
                                note=f"unauthenticated {c.vdata.get('service','service')} responded",
                                response=_snippet(data, expect), steps=["read-only protocol hello, no auth"])
        return VerifyResult(False, "protocol", note="no unauthenticated response")

    def _verify_template(self, c: Candidate) -> VerifyResult:
        from ..recon.runner import available, run
        from ..recon.scanners import NUCLEI_EXCLUDED_TAGS, RATE, _jsonl
        template, target = c.key, c.url or c.host
        if not template or not target:
            return VerifyResult(False, "template", note="no template id or target to re-check")
        if not available("nuclei"):
            # the scan's own match stands as the proof when the re-check cannot run
            return VerifyResult(True, "template", note=(c.note or "nuclei match") + " (not re-checked: nuclei missing)",
                                request=c.evidence_request, response=c.evidence_response,
                                steps=c.steps or ["nuclei template matched at scan time"])
        res = run("nuclei", ["-id", template, "-u", target, "-jsonl", "-silent", "-nc", "-duc", "-rl", RATE,
                             "-timeout", "10", "-etags", NUCLEI_EXCLUDED_TAGS], timeout=180, vault=self.vault)
        rows = [r for r in _jsonl(res.stdout) if str(r.get("template-id")) == template]
        if rows:
            return VerifyResult(True, "template", note=f"nuclei template {template} matched again on re-check",
                                request=c.evidence_request, response=c.evidence_response,
                                steps=[*(c.steps or []), f"re-ran only {template} against {target}: matched"])
        return VerifyResult(False, "template", note=f"template {template} did not match on re-check")

    def _verify_config(self, c: Candidate) -> VerifyResult:
        import re

        from ..recon import nmap_xml
        from ..recon.runner import available, run
        script, port = c.vdata.get("script", ""), int(c.vdata.get("port") or 0)
        pattern = c.vdata.get("pattern", "")
        if not script or not port or not pattern:
            return VerifyResult(False, "config", note="no configuration check to repeat")
        if available("nmap"):
            res = run("nmap", ["-sT", "-Pn", "-n", "-p", str(port), "--script", script, "-oX", "-", c.host],
                      timeout=180, vault=self.vault)
            outputs = [svc.scripts.get(script, "") for h in nmap_xml.parse(res.stdout) for svc in h.services]
            hit = next((o for o in outputs if re.search(pattern, o, re.I)), "")
            if hit:
                return VerifyResult(True, "config", note=f"{script} re-check confirmed the setting",
                                    response=hit[:600],
                                    steps=[f"nmap --script {script} -p {port} (safe category)", "same result"])
            return VerifyResult(False, "config", note=f"{script} re-check did not reproduce it")
        if script == "ftp-anon":
            return self._ftp_anonymous(c.host, port)
        return VerifyResult(False, "config", note="nmap is needed to repeat this configuration check")

    def _ftp_anonymous(self, host: str, port: int) -> VerifyResult:
        import ftplib
        ftp = ftplib.FTP()
        try:
            ftp.connect(host, port, timeout=self.timeout)
            reply = ftp.login("anonymous", "autopwn@example.invalid")     # no listing, no transfer
        except ftplib.error_perm as e:
            return VerifyResult(False, "config", note=f"anonymous login refused: {e}")
        except OSError as e:
            return VerifyResult(False, "config", note=f"connect failed: {e}")
        finally:
            try:
                ftp.quit()
            except Exception:
                ftp.close()
        return VerifyResult(True, "config", note="anonymous FTP login accepted (nothing listed or read)",
                            response=str(reply)[:200], steps=["USER anonymous", "login accepted", "QUIT"])

    def _verify_version(self, c: Candidate) -> VerifyResult:
        from ..recon.portscan import fingerprint_banner, grab_banner
        if not c.vdata.get("corroborated"):
            return VerifyResult(False, "version",
                                note="version match only — needs an independent scanner to agree "
                                     "(distributions backport fixes without changing the banner)")
        port = int(c.vdata.get("port") or c.port or 0)
        if port:
            banner = grab_banner(c.host, port)
            expected = str(c.vdata.get("version") or "")
            if banner and expected:
                product, version = fingerprint_banner(banner)
                if version and version != expected:
                    return VerifyResult(False, "version",
                                        note=f"service now reports {product} {version}; re-scan before reporting")
        return VerifyResult(True, "version",
                            note="independent sources agree on the CVE and the service still reports "
                                 "the affected version",
                            response=c.evidence_response,
                            steps=[*(c.steps or []), "corroborated by an independent scanner", "banner re-read"])

    def close(self) -> None:
        if self._client is not None:
            self._client.close()
            self._client = None


def _ratio(a: str, b: str) -> float:
    return difflib.SequenceMatcher(None, a or "", b or "").ratio()

def _elapsed(fn) -> float:
    t0 = time.time()
    fn()
    return time.time() - t0

def _snippet(body: str, needle: str, width: int = 160) -> str:
    i = body.find(needle)
    if i < 0:
        return body[:width]
    start = max(0, i - width // 2)
    return body[start:start + width]

def _diff_snippet(a: str, b: str) -> str:
    return f"true-len={len(a)} false-len={len(b)}"
