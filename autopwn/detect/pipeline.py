"""Findings pipeline: normalize + dedup (Stage 5), CVSS from the class table or
the source's vector, suspected → verified (Stage 6). Only verified findings are
reportable.
"""
from __future__ import annotations

import hashlib
import threading
from dataclasses import dataclass

from ..core.findings import Evidence, Finding, Severity, SeverityInfo, Status, Target
from ..normalize import GENERIC_CLASSES, HostAliases, identity, independent, normalize_cves
from ..normalize import cpe as cpe_mod
from .model import Candidate, VerifyResult
from .signatures import VULN_CLASSES


def _finding_id(candidate: Candidate) -> str:
    cves = normalize_cves(candidate.cves)
    if cves:                                  # one id per asset + CVE set, whatever the source
        ident = identity(candidate)
        raw = f"{ident.host}|{ident.port or ''}|{','.join(cves)}"
        return "AP-" + hashlib.sha1(raw.encode()).hexdigest()[:8].upper()
    base = candidate.dedup_key()[:4]          # ids stay stable for findings without a key
    raw = "|".join(str(x) for x in base) + (f"|{candidate.key}" if candidate.key else "")
    return "AP-" + hashlib.sha1(raw.encode()).hexdigest()[:8].upper()


def _score(candidate: Candidate, vc) -> tuple[float, str]:
    """(score, vector): a source vector wins, then a source score, then the class table."""
    if candidate.cvss_vector:
        from ..risk.cvss import score_or_none
        scored = score_or_none(candidate.cvss_vector)
        if scored is not None:
            return scored.base_score, scored.vector
    if candidate.cvss is not None:
        return candidate.cvss, ""
    return vc.cvss_score, vc.cvss_vector


def make_finding(candidate: Candidate) -> Finding:
    """Build a SUSPECTED finding from a candidate, scored off the class table."""
    vc = VULN_CLASSES[candidate.class_id]
    score, vector = _score(candidate, vc)
    ident = identity(candidate)
    return Finding(
        id=_finding_id(candidate),
        title=candidate.title or vc.title,
        target=Target(host=candidate.host, url=candidate.url or None,
                      param=candidate.param or None),
        severity=SeverityInfo(cvss_score=score, cvss_vector=vector,
                              rating=Severity.from_cvss(score)),
        owasp=vc.owasp, cwe=candidate.cwe or vc.cwe,
        evidence=Evidence(request=candidate.evidence_request,
                          response=candidate.evidence_response,
                          steps=list(candidate.steps)),
        safe_poc=candidate.note,
        detection_guidance=vc.detection_guidance,
        remediation=candidate.remediation or vc.remediation,
        confidence=candidate.confidence,
        status=Status.SUSPECTED,
        cves=list(ident.cves),
        cpe=candidate.cpe,
        port=ident.port,
        sources=[candidate.source],
        fingerprint=ident.fingerprint(),
        known_exploited=candidate.known_exploited,
    )


@dataclass
class _Item:
    finding: Finding
    candidate: Candidate
    merged: int = 0                     # how many duplicate observations were folded in

    @property
    def corroborated(self) -> bool:
        return independent(self.finding.sources)


class FindingsPipeline:
    """Normalizes and dedups candidates into findings (Stage 5) and runs
    verification to promote them (Stage 6).

    Safe to share across concurrent workers (e.g. parallel recon/detection
    agents): all access to the shared tables goes through `_lock`."""

    def __init__(self, ctx=None, aliases: HostAliases | None = None):
        self.ctx = ctx
        self.aliases = aliases or HostAliases()
        self._items: dict[str, _Item] = {}          # fingerprint -> item
        self._by_cve: dict[tuple, str] = {}         # (host, port, cve) -> fingerprint
        self._lock = threading.RLock()
        self.correlations: list[dict] = []          # which rule merged what (explainable)

    def _canonical(self, candidate: Candidate) -> Candidate:
        candidate.host = self.aliases.canonical(candidate.host)
        candidate.cves = normalize_cves(candidate.cves)
        if candidate.cpe:
            c = cpe_mod.parse(candidate.cpe)
            candidate.cpe = str(c) if c else candidate.cpe
        return candidate

    def _match(self, candidate: Candidate) -> tuple[_Item | None, str]:
        ident = identity(candidate, self.aliases)
        fp = ident.fingerprint()
        if fp in self._items:
            return self._items[fp], "C1-same-fingerprint"
        for cve in ident.cves:                       # C2: any shared CVE on the same asset
            hit = self._by_cve.get((ident.host, ident.port, cve))
            if hit is not None and hit in self._items:
                return self._items[hit], "C2-shared-cve"
        return None, ""

    def add(self, candidate: Candidate) -> Finding:
        if candidate.class_id not in VULN_CLASSES:
            raise KeyError(f"unknown vuln class: {candidate.class_id}")
        candidate = self._canonical(candidate)
        with self._lock:
            existing, rule = self._match(candidate)
            if existing is not None:
                self._merge(existing, candidate, rule)
                finding = existing.finding
            else:
                if candidate.class_id in GENERIC_CLASSES and self._superseded(candidate):
                    self.correlations.append({"rule": "C4-generic-superseded", "host": candidate.host,
                                              "class": candidate.class_id})
                    return make_finding(candidate)            # not stored: a specific CVE finding covers it
                finding = make_finding(candidate)
                self._items[finding.fingerprint] = _Item(finding, candidate)
                self._index(finding)
                self._drop_generic(finding)
        self._persist(finding)
        return finding

    def _index(self, f: Finding) -> None:
        for cve in f.cves:
            self._by_cve.setdefault((f.target.host, f.port, cve), f.fingerprint)

    def _merge(self, item: _Item, c: Candidate, rule: str) -> None:
        f = item.finding
        item.merged += 1
        before = list(f.sources)
        f.sources = list(dict.fromkeys([*f.sources, c.source]))
        new_cves = sorted(set(f.cves) | set(c.cves))
        f.cves = new_cves
        f.cpe = f.cpe or c.cpe
        f.known_exploited = f.known_exploited or c.known_exploited
        if c.cvss_vector and not f.severity.cvss_vector:
            score, vector = _score(c, VULN_CLASSES[c.class_id])
            f.severity = SeverityInfo(cvss_score=score, cvss_vector=vector, rating=Severity.from_cvss(score))
        # keep the stronger evidence (and its verification method)
        if c.confidence > item.candidate.confidence or (
                item.candidate.method in ("manual", "version") and c.method not in ("manual", "version")):
            c.cves = new_cves
            item.candidate = c
            f.confidence = max(f.confidence, c.confidence)
        item.candidate.cves = new_cves
        self._index(f)
        if f.sources != before:
            self.correlations.append({"rule": rule, "finding": f.id, "sources": list(f.sources),
                                      "corroborated": item.corroborated})

    def _superseded(self, c: Candidate) -> bool:
        ident = identity(c, self.aliases)
        return any(i.finding.cves and i.finding.target.host == ident.host
                   and (ident.port is None or i.finding.port == ident.port)
                   for i in self._items.values())

    def _drop_generic(self, f: Finding) -> None:
        if not f.cves:
            return
        for fp, item in list(self._items.items()):
            g = item.finding
            if (item.candidate.class_id in GENERIC_CLASSES and g.status is Status.SUSPECTED
                    and g.target.host == f.target.host and (g.port is None or g.port == f.port)):
                del self._items[fp]
                self.correlations.append({"rule": "C4-generic-superseded", "dropped": g.id, "by": f.id})

    def add_all(self, candidates: list[Candidate]) -> list[Finding]:
        return [self.add(c) for c in candidates]

    def verify_all(self, verifier) -> list[Finding]:
        """Run the safe verifier over every still-suspected item. Returns the
        findings newly promoted to VERIFIED."""
        promoted: list[Finding] = []
        with self._lock:
            items = list(self._items.values())
        for item in items:
            if item.finding.status is Status.VERIFIED:
                continue
            item.candidate.vdata["corroborated"] = item.corroborated
            res: VerifyResult = verifier.verify(item.candidate)
            if self.ctx is not None:
                self.ctx.logger.info("verify", finding=item.finding.id,
                                     cls=item.candidate.class_id, method=res.method,
                                     verified=res.verified, note=res.note)
            if res.verified:
                self._promote(item, res)
                promoted.append(item.finding)
        return promoted

    def _promote(self, item: _Item, res: VerifyResult) -> None:
        f = item.finding
        f.status = Status.VERIFIED
        f.confidence = max(f.confidence, 0.95)
        if res.request:
            f.evidence.request = res.request
        if res.response:
            f.evidence.response = res.response
        if res.steps:
            f.evidence.steps = list(res.steps)
        f.safe_poc = res.note or f.safe_poc
        self._persist(f)

    def all(self) -> list[Finding]:
        with self._lock:
            return [i.finding for i in self._items.values()]

    def suspected(self) -> list[Finding]:
        return [f for f in self.all() if f.status is Status.SUSPECTED]

    def reportable(self) -> list[Finding]:
        """Only verified findings are reportable (the FP filter), severity-sorted."""
        verified = [f for f in self.all() if f.is_reportable]
        return sorted(verified, key=lambda f: f.severity.cvss_score, reverse=True)

    def restore(self, findings: list[Finding]) -> None:
        """Reload findings saved by an earlier part of this run. Verified ones need
        nothing more; suspected ones can only be re-verified by detecting them again."""
        by_title = {vc.title: vc.id for vc in VULN_CLASSES.values()}
        for f in findings:
            class_id = by_title.get(f.title)
            if class_id is None:
                continue
            cand = Candidate(class_id, host=f.target.host, url=f.target.url or "",
                             param=f.target.param or "", confidence=f.confidence,
                             method="manual", note=f.safe_poc)
            with self._lock:
                f.fingerprint = f.fingerprint or identity(cand, self.aliases).fingerprint()
                self._items[f.fingerprint] = _Item(f, cand)
                self._index(f)

    def _persist(self, finding: Finding) -> None:
        if self.ctx is not None:
            self.ctx.store.save_finding(self.ctx.run_id, finding)
