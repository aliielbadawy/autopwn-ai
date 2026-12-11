"""Stage 4 - vulnerability scanning over the Stage-3 service inventory.

    version-based detection   fingerprinted product + version -> CVE rules
                              (bundled data/version_rules.json + your own file)
    configuration checks      read-only NSE script output (nmap "safe" scripts)
                              -> anonymous FTP, SSHv1, weak SSH algorithms,
                              weak TLS, SMB signing not required, risky HTTP methods

Signature/template scanning (nuclei, `template_scan`) and Greenbone/OpenVAS
(`greenbone_scan`, `greenbone_import`) feed the same pipeline. Every source
emits Candidates; Stage 5 merges what overlaps.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path

from ..normalize import cpe as cpe_mod
from ..normalize.versions import VersionRange
from .model import Candidate


@dataclass(frozen=True)
class VersionRule:
    id: str
    products: tuple[str, ...]
    ranges: tuple[VersionRange, ...]
    cves: tuple[str, ...]
    title: str
    cvss_vector: str = ""
    known_exploited: bool = False
    remediation: str = ""
    references: tuple[str, ...] = ()
    note: str = ""

    def matches(self, product_keys: set[str], version: str) -> bool:
        return bool(product_keys & set(self.products)) and any(r.contains(version) for r in self.ranges)

    @classmethod
    def from_dict(cls, d: dict) -> VersionRule:
        return cls(id=str(d["id"]), products=tuple(p.lower() for p in d.get("products", [])),
                   ranges=tuple(VersionRange.from_dict(r) for r in d.get("ranges", [])),
                   cves=tuple(d.get("cves", [])), title=str(d.get("title", d["id"])),
                   cvss_vector=str(d.get("cvss_vector", "")), known_exploited=bool(d.get("known_exploited")),
                   remediation=str(d.get("remediation", "")), references=tuple(d.get("references", [])),
                   note=str(d.get("note", "")))


def load_rules(extra_file: str | Path | None = None) -> list[VersionRule]:
    text = resources.files("autopwn.detect").joinpath("data/version_rules.json").read_text("utf-8")
    rules = [VersionRule.from_dict(r) for r in json.loads(text)["rules"]]
    if extra_file:
        p = Path(extra_file).expanduser()
        data = json.loads(p.read_text("utf-8"))
        rules += [VersionRule.from_dict(r) for r in (data.get("rules", []) if isinstance(data, dict) else data)]
    return rules


def _product_keys(svc) -> set[str]:
    keys = set()
    for c in svc.cpe or []:
        parsed = cpe_mod.parse(c)
        if parsed:
            keys.add(parsed.product.lower())
    if svc.product:
        keys.add(svc.product.lower())
        keys.add(svc.product.lower().split(" ")[0])
    return keys


def _version_of(svc) -> str:
    for c in svc.cpe or []:
        parsed = cpe_mod.parse(c)
        if parsed and parsed.version not in ("*", "", "-"):
            return parsed.version
    return (svc.version or "").split(" ")[0]


def version_candidates(surface, rules: list[VersionRule]) -> list[Candidate]:
    out: list[Candidate] = []
    for svc in surface.services:
        version = _version_of(svc)
        if not version:
            continue
        keys = _product_keys(svc)
        for rule in rules:
            if not rule.matches(keys, version):
                continue
            label = f"{svc.product or 'service'} {version}".strip()
            out.append(Candidate(
                "known_vulnerability", host=surface.host, param=str(svc.port), port=svc.port, proto=svc.proto,
                confidence=0.5, method="version", source="version-rules", key=rule.id,
                title=rule.title, cves=list(rule.cves), cpe=(svc.cpe[0] if svc.cpe else ""),
                cvss_vector=rule.cvss_vector, known_exploited=rule.known_exploited,
                remediation=rule.remediation, references=list(rule.references),
                note=f"{label} on :{svc.port} is in the affected range of {', '.join(rule.cves)}"
                     + (f" ({rule.note})" if rule.note else ""),
                evidence_response=(svc.banner or label)[:400],
                vdata={"port": svc.port, "product_keys": sorted(keys), "rule": rule.id, "version": version},
                steps=[f"fingerprint {label} on :{svc.port}", f"version in range of rule {rule.id}",
                       "stays suspected unless an independent scanner confirms (backports)"]))
    return out


@dataclass(frozen=True)
class ConfigCheck:
    id: str
    script: str
    pattern: re.Pattern
    class_id: str
    title: str
    cvss_vector: str
    cwe: str
    remediation: str
    extract: re.Pattern | None = None


_WEAK_SSH = r"(diffie-hellman-group1-sha1|arcfour\w*|3des-cbc|blowfish-cbc|cast128-cbc|hmac-md5\S*|hmac-sha1-96)"

CONFIG_CHECKS: tuple[ConfigCheck, ...] = (
    ConfigCheck("ftp-anonymous", "ftp-anon", re.compile(r"Anonymous FTP login allowed", re.I),
                "insecure_configuration", "Anonymous FTP login allowed",
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", "CWE-284",
                "Disable anonymous login (vsftpd: anonymous_enable=NO) or restrict it to a read-only, "
                "empty chroot that holds nothing sensitive."),
    ConfigCheck("ssh-v1", "sshv1", re.compile(r"Server supports SSHv1", re.I),
                "insecure_configuration", "SSH protocol version 1 enabled",
                "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", "CWE-327",
                "Allow only SSH protocol 2 (OpenSSH: remove 'Protocol 1')."),
    ConfigCheck("ssh-weak-algorithms", "ssh2-enum-algos", re.compile(_WEAK_SSH, re.I),
                "insecure_configuration", "Weak SSH key-exchange, cipher or MAC algorithms offered",
                "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N", "CWE-327",
                "Restrict KexAlgorithms, Ciphers and MACs in sshd_config to modern choices "
                "(curve25519, chacha20-poly1305 / aes-gcm, hmac-sha2-*-etm).", extract=re.compile(_WEAK_SSH, re.I)),
    ConfigCheck("tls-weak", "ssl-enum-ciphers",
                re.compile(r"(SSLv3|TLSv1\.0|TLSv1\.1)\s*:|least strength:\s*[C-F]", re.I),
                "weak_tls", "Weak TLS protocol or cipher suites offered",
                "", "CWE-326",
                "Disable SSLv3/TLS 1.0/1.1 and weak suites; offer TLS 1.2+ with AEAD ciphers only.",
                extract=re.compile(r"SSLv3|TLSv1\.0|TLSv1\.1|least strength:\s*[A-F]", re.I)),
    ConfigCheck("smb-signing-not-required", "smb2-security-mode",
                re.compile(r"signing enabled but not required", re.I),
                "insecure_configuration", "SMB message signing not required",
                "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N", "CWE-345",
                "Require SMB signing (GPO 'Digitally sign communications (always)' / "
                "Samba 'server signing = mandatory')."),
    ConfigCheck("smb1-signing-disabled", "smb-security-mode",
                re.compile(r"message_signing:\s*disabled", re.I),
                "insecure_configuration", "SMB message signing disabled",
                "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N", "CWE-345",
                "Enable and require SMB signing; disable SMBv1."),
    ConfigCheck("http-trace", "http-methods", re.compile(r"Potentially risky methods:.*\bTRACE\b", re.I),
                "insecure_configuration", "HTTP TRACE method enabled",
                "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", "CWE-16",
                "Disable TRACE (Apache: TraceEnable off; nginx rejects it by default)."),
)


def config_candidates(surface) -> list[Candidate]:
    out: list[Candidate] = []
    for svc in surface.services:
        for check in CONFIG_CHECKS:
            output = (svc.scripts or {}).get(check.script, "")
            if not output or not check.pattern.search(output):
                continue
            detail = ""
            if check.extract is not None:
                hits = sorted({m.group(0) for m in check.extract.finditer(output)})
                detail = ", ".join(hits[:8])
            out.append(Candidate(
                check.class_id, host=surface.host, param=str(svc.port), port=svc.port, proto=svc.proto,
                confidence=0.85, method="config", source="nmap", key=check.id,
                title=check.title, cwe=check.cwe, cvss_vector=check.cvss_vector,
                remediation=check.remediation,
                note=f"{check.title} on :{svc.port}" + (f" ({detail})" if detail else ""),
                evidence_response=output[:800],
                vdata={"port": svc.port, "script": check.script, "pattern": check.pattern.pattern,
                       "check": check.id},
                steps=[f"nmap --script {check.script} -p {svc.port} (safe category)",
                       f"output matched: {check.pattern.pattern}"]))
    return out


@dataclass
class ScanSummary:
    host: str
    version: list[Candidate] = field(default_factory=list)
    config: list[Candidate] = field(default_factory=list)

    @property
    def all(self) -> list[Candidate]:
        return [*self.version, *self.config]


def scan_surface(surface, rules: list[VersionRule]) -> ScanSummary:
    return ScanSummary(surface.host, version_candidates(surface, rules), config_candidates(surface))
