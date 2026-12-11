"""Stages 2-6 of the scanning pipeline: discovery, enumeration, vulnerability
scanning, normalization/correlation and safe validation (stage 7 is covered by
test_risk.py; here only its new inputs)."""
from __future__ import annotations

import contextlib
import socket
import threading
import xml.etree.ElementTree as ET

import pytest

from autopwn.detect import FindingsPipeline, SafeVerifier, vulnscan
from autopwn.detect import greenbone as gvm
from autopwn.detect.model import Candidate
from autopwn.govern.scope import ScopeGuard
from autopwn.llm.provider import ToolCall
from autopwn.normalize import HostAliases, cpe, identity, normalize_cves, versions
from autopwn.recon import discovery, nmap_xml, portscan
from autopwn.recon.runner import CommandResult
from autopwn.recon.target_model import Service, Surface


def guard(in_scope, out=(), auth=True):
    return ScopeGuard(lambda: list(in_scope), lambda: list(out), lambda: auth)


# ------------------------------------------------------------- versions / CPE (stage 5)

@pytest.mark.parametrize("a,b,cmp", [
    ("7.4", "7.4p1", -1), ("7.4p1", "7.5", -1), ("9.8p1", "9.7p1", 1), ("2.4", "2.4.0", 0),
    ("1.3.5rc3", "1.3.5", -1), ("5.7.33-0ubuntu0.18.04.1", "5.7.33", 0), ("1.0.1g", "1.0.1f", 1),
    ("10.0", "9.9", 1),
])
def test_version_compare(a, b, cmp):
    assert versions.compare(a, b) == cmp


def test_version_ranges():
    r = versions.VersionRange(start_including="8.5p1", end_excluding="9.8p1")
    assert r.contains("8.9p1") and r.contains("8.5p1") and not r.contains("9.8p1") and not r.contains("8.4p1")
    assert versions.VersionRange(exact="2.3.4").contains("2.3.4")
    assert not versions.VersionRange().contains("1.0")          # no bounds = matches nothing
    assert not r.contains("unknown")


def test_cpe_parse_and_normalize():
    c = cpe.parse("cpe:/a:openbsd:openssh:7.4p1")
    assert (c.vendor, c.product, c.version) == ("openbsd", "openssh", "7.4p1")
    assert str(c) == "cpe:2.3:a:openbsd:openssh:7.4p1:*:*:*:*:*:*:*"
    assert cpe.parse("cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*").version == "2.4.49"
    assert cpe.normalize(["cpe:/a:apache:http_server"], version="2.4.49") == \
        ["cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"]
    assert cpe.normalize([], product="Apache httpd", version="2.4.49 ((Unix))")[0].startswith(
        "cpe:2.3:a:apache:http_server:2.4.49")
    assert cpe.normalize([], product="NoSuchThing") == []
    assert normalize_cves(["cve-2021-41773", "x CVE-2021-42013 y", "nope"]) == ["CVE-2021-41773", "CVE-2021-42013"]


# ------------------------------------------------------------------- scope (stage 1)

def test_cidr_scope_must_be_fully_covered():
    g = guard(["10.0.5.0/24"], out=["10.0.5.1"])
    assert g.check_host("10.0.5.0/25").allowed
    assert not g.check_host("10.0.0.0/16").allowed                 # wider than authorized
    assert not guard(["10.0.5.0/24"], out=["10.0.5.0/26"]).check_host("10.0.5.0/27").allowed
    assert not g.check_host("10.0.5.1").allowed                    # explicit exclusion still wins
    # the old behaviour only looked at the network address of a range
    assert not guard(["10.0.0.0"]).check_host("10.0.0.0/24").allowed


# -------------------------------------------------------------- discovery (stage 2)

def test_expand_cidr_skips_network_broadcast_and_caps():
    addrs, cut = discovery.expand(["192.168.1.0/30", "192.168.1.1", "host.lab"])
    assert addrs == ["192.168.1.1", "192.168.1.2", "host.lab"] and not cut
    addrs, cut = discovery.expand(["10.0.0.0/16"], max_hosts=10)
    assert len(addrs) == 10 and cut


def test_discovery_never_probes_out_of_scope(monkeypatch):
    probed = []
    monkeypatch.setattr(discovery, "tcp_ping", lambda h, *a, **k: probed.append(h) or [22])
    res = discovery.discover(["10.0.5.0/29"], guard=guard(["10.0.5.0/24"], out=["10.0.5.3"]),
                             methods=["tcp"], rate=0)
    assert "10.0.5.3" not in probed and res.skipped_out_of_scope == ["10.0.5.3"]
    assert [h.address for h in res.alive] == ["10.0.5.1", "10.0.5.2", "10.0.5.4", "10.0.5.5", "10.0.5.6"]
    assert res.alive[0].methods == ["tcp"] and res.alive[0].open_ports == [22]


def test_tcp_ping_counts_refused_as_alive():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        s.listen()
        port = s.getsockname()[1]
        assert discovery.tcp_ping("127.0.0.1", [port]) == [port]
    assert discovery.tcp_ping("127.0.0.1", [port]) == []          # closed now: RST = up


def test_icmp_and_arp_degrade_without_root(monkeypatch):
    monkeypatch.setattr(discovery, "is_root", lambda: False)
    monkeypatch.setattr(discovery, "available", lambda b: False)
    res = discovery.discover(["127.0.0.1"], methods=["icmp", "arp"])
    assert res.alive == [] and any("icmp skipped" in n for n in res.notes) and any("arp" in n for n in res.notes)


NMAP_XML = """<?xml version="1.0"?><nmaprun>
<host><status state="up" reason="arp-response"/>
<address addr="10.0.5.7" addrtype="ipv4"/><address addr="AA:BB:CC:DD:EE:FF" addrtype="mac" vendor="Acme"/>
<hostnames><hostname name="app.lab" type="PTR"/></hostnames>
<ports>
<port protocol="tcp" portid="21"><state state="open"/><service name="ftp" product="vsftpd" version="2.3.4">
<cpe>cpe:/a:vsftpd:vsftpd:2.3.4</cpe></service>
<script id="ftp-anon" output="Anonymous FTP login allowed (FTP code 230)"/></port>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH"
 version="8.9p1 Ubuntu 3ubuntu0.1" extrainfo="Ubuntu Linux; protocol 2.0"><cpe>cpe:/a:openbsd:openssh:8.9p1</cpe></service>
<script id="ssh2-enum-algos" output="kex_algorithms: diffie-hellman-group1-sha1 curve25519-sha256 encryption: aes128-ctr 3des-cbc"/></port>
<port protocol="tcp" portid="23"><state state="closed"/><service name="telnet"/></port>
</ports></host>
<host><status state="down"/><address addr="10.0.5.8" addrtype="ipv4"/></host>
</nmaprun>"""


def test_nmap_xml_parse():
    hosts = nmap_xml.parse(NMAP_XML)
    up = [h for h in hosts if h.status == "up"]
    assert len(up) == 1 and up[0].mac == "AA:BB:CC:DD:EE:FF" and up[0].hostname == "app.lab"
    ports = {s.port: s for s in up[0].services}
    assert set(ports) == {21, 22}                                  # closed ports dropped
    assert ports[22].product == "OpenSSH" and ports[22].cpe == ["cpe:/a:openbsd:openssh:8.9p1"]
    assert "Anonymous" in ports[21].scripts["ftp-anon"]
    assert nmap_xml.parse("not xml") == []


# ------------------------------------------------------------ enumeration (stage 3)

def test_parse_ports_and_banners():
    assert portscan.parse_ports("22, 80,8000-8002") == [22, 80, 8000, 8001, 8002]
    assert len(portscan.parse_ports("1-65535")) == portscan.MAX_PORTS
    assert portscan.parse_ports("0,70000,abc") == []
    assert portscan._compress([22, 80, 81, 82, 443]) == "22,80-82,443"
    assert portscan.fingerprint_banner("SSH-2.0-OpenSSH_7.4p1 Debian-10") == ("OpenSSH", "7.4p1")
    assert portscan.fingerprint_banner("220 (vsFTPd 2.3.4)") == ("vsftpd", "2.3.4")
    assert portscan.fingerprint_banner("HTTP/1.1 200 OK\r\nServer: Apache/2.4.49 (Unix)") == ("Apache httpd", "2.4.49")


@contextlib.contextmanager
def banner_server(banner: bytes):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen()
    stop = threading.Event()

    def loop():
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                c, _ = srv.accept()
            except OSError:
                continue
            with c:
                with contextlib.suppress(OSError):
                    c.sendall(banner)
    t = threading.Thread(target=loop, daemon=True)
    t.start()
    try:
        yield srv.getsockname()[1]
    finally:
        stop.set()
        t.join(1)
        srv.close()


def test_enumerate_without_nmap_grabs_and_fingerprints(monkeypatch):
    monkeypatch.setattr(portscan, "available", lambda b: False)
    monkeypatch.setattr(portscan, "is_root", lambda: False)
    with banner_server(b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3\r\n") as port:
        surface, res = portscan.enumerate_services("127.0.0.1", ports=str(port), scan_type="syn")
    assert res.scan_type == "connect" and any("SYN scan needs root" in n for n in res.notes)
    svc = surface.services[0]
    assert (svc.product, svc.version) == ("OpenSSH", "8.9p1")
    assert svc.cpe == ["cpe:2.3:a:openbsd:openssh:8.9p1:*:*:*:*:*:*:*"]


def test_enumerate_with_nmap_uses_safe_flags(monkeypatch):
    seen = {}

    def fake_run(binary, args, **kw):
        seen["args"] = args
        return CommandResult(ok=True, binary=binary, argv_redacted=[binary], stdout=NMAP_XML)
    monkeypatch.setattr(portscan, "available", lambda b: True)
    monkeypatch.setattr(portscan, "run", fake_run)
    monkeypatch.setattr(portscan, "is_root", lambda: True)
    surface, res = portscan.enumerate_services("10.0.5.7", ports="21-23", scan_type="syn", scripts=True)
    a = seen["args"]
    assert a[0] == "-sS" and "-sV" in a and a[-1] == "10.0.5.7" and a[a.index("-p") + 1] == "21-23"
    scripts = a[a.index("--script") + 1].split(",")
    assert set(scripts) <= set(portscan.SAFE_SCRIPTS)
    assert {s.port for s in surface.services} == {21, 22}


# ------------------------------------------------------- vulnerability scanning (stage 4)

def _surface():
    hosts = nmap_xml.parse(NMAP_XML)
    svcs = [portscan._enrich(s) for s in hosts[0].services]
    return Surface(host="10.0.5.7", domain="network", services=svcs)


def test_version_rules_match_cves():
    cands = vulnscan.version_candidates(_surface(), vulnscan.load_rules())
    by_cve = {c.cves[0]: c for c in cands}
    assert {"CVE-2011-2523", "CVE-2024-6387"} <= set(by_cve)
    assert "CVE-2018-15473" not in by_cve                    # 8.9p1 is past that range
    c = by_cve["CVE-2024-6387"]
    assert c.method == "version" and c.source == "version-rules" and c.port == 22
    assert c.cvss_vector.startswith("CVSS:3.1/AV:N/AC:H")


def test_extra_rules_file(tmp_path):
    f = tmp_path / "rules.json"
    f.write_text('{"rules": [{"id": "x", "products": ["openssh"], "ranges": [{"exact": "8.9p1"}], '
                 '"cves": ["CVE-2099-0001"], "title": "made up"}]}')
    cands = vulnscan.version_candidates(_surface(), vulnscan.load_rules(f))
    assert any(c.cves == ["CVE-2099-0001"] for c in cands)


def test_config_checks_from_nse_output():
    cands = {c.key: c for c in vulnscan.config_candidates(_surface())}
    assert set(cands) == {"ftp-anonymous", "ssh-weak-algorithms"}
    weak = cands["ssh-weak-algorithms"]
    assert "3des-cbc" in weak.note and "diffie-hellman-group1-sha1" in weak.note and weak.method == "config"


GVM_REPORT = """<get_reports_response><report id="r1"><report><results>
<result id="a"><name>OpenSSH regreSSHion</name><host>10.0.5.7<hostname>app.lab</hostname></host>
 <port>22/tcp</port><nvt oid="1.3.6.1.4.1.25623.1.0.1"><name>OpenSSH RCE (regreSSHion)</name>
 <severities><severity type="cvss_base_v3"><value>CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H</value></severity></severities>
 <refs><ref type="cve" id="CVE-2024-6387"/><ref type="url" id="https://example.invalid/a"/></refs>
 <solution>Update to 9.8p1</solution></nvt>
 <severity>8.1</severity><qod><value>80</value></qod><description>Installed version: 8.9p1</description></result>
<result id="b"><host>10.0.5.7</host><port>general/tcp</port><nvt oid="1.2"><name>OS detection</name></nvt>
 <severity>0.0</severity><qod><value>80</value></qod></result>
<result id="c"><host>10.0.5.7</host><port>443/tcp</port><nvt oid="1.3"><name>Weak cipher</name></nvt>
 <severity>5.0</severity><qod><value>99</value></qod></result>
<result id="d"><host>10.0.5.7</host><port>80/tcp</port><nvt oid="1.4"><name>Guess</name></nvt>
 <severity>5.0</severity><qod><value>30</value></qod></result>
<result id="e"><host>8.8.8.8</host><port>22/tcp</port><nvt oid="1.5"><name>Other host</name></nvt>
 <severity>9.0</severity><qod><value>99</value></qod></result>
</results></report></report></get_reports_response>"""


def test_greenbone_report_parse():
    cands = gvm.parse_report(GVM_REPORT)
    assert [c.key for c in cands] == ["1.3.6.1.4.1.25623.1.0.1", "1.3", "1.5"]   # log + low QoD dropped
    ssh = cands[0]
    assert ssh.cves == ["CVE-2024-6387"] and ssh.port == 22 and ssh.method == "version"
    assert ssh.class_id == "known_vulnerability" and ssh.cvss_vector.startswith("CVSS:3.1")
    assert cands[1].method == "direct" and cands[1].class_id == "scanner_finding"
    with pytest.raises(ValueError):
        gvm.parse_report("<<<")


class FakeGmp:
    def __init__(self):
        self.calls = []

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def authenticate(self, u, p):
        self.calls.append(("auth", u))

    def create_target(self, **kw):
        self.calls.append(("target", kw))
        return ET.fromstring('<r id="t1"/>')

    def create_task(self, **kw):
        self.calls.append(("task", kw))
        return ET.fromstring('<r id="k1"/>')

    def start_task(self, tid):
        return ET.fromstring("<r><report_id>rep1</report_id></r>")

    def get_task(self, tid):
        return ET.fromstring('<r><task id="k1"><status>Done</status><progress>-1</progress>'
                             '<last_report><report id="rep1"/></last_report></task></r>')

    def get_report(self, rid, **kw):
        return ET.fromstring(GVM_REPORT)


def test_greenbone_client(monkeypatch):
    monkeypatch.setenv("GVM_USERNAME", "u")
    monkeypatch.setenv("GVM_PASSWORD", "p")
    fake = FakeGmp()
    client = gvm.GreenboneClient(gmp_factory=lambda: fake)
    started = client.start_scan(["10.0.5.7"], name="t")
    assert started["task_id"] == "k1" and started["report_id"] == "rep1"
    task = dict(fake.calls)["task"]
    assert task["config_id"] == gvm.FULL_AND_FAST
    assert client.status("k1") == ("Done", -1, "rep1")
    assert "CVE-2024-6387" in client.report_xml("rep1")
    with pytest.raises(gvm.GreenboneError):
        gvm.GreenboneClient(gvm.GreenboneSettings(scan_config="not-a-safe-config"))
    monkeypatch.delenv("GVM_PASSWORD")
    with pytest.raises(gvm.GreenboneError, match="GVM_PASSWORD"):
        client.start_scan(["10.0.5.7"], name="t")


# ------------------------------------------------- normalization and dedup (stage 5)

def _ver(host="10.0.5.7"):
    return vulnscan.version_candidates(Surface(host=host, services=[
        Service(22, product="OpenSSH", version="8.9p1", cpe=["cpe:/a:openbsd:openssh:8.9p1"])]),
        vulnscan.load_rules())[0]


def test_same_cve_from_three_sources_is_one_finding():
    p = FindingsPipeline()
    p.add(_ver())
    p.add(gvm.parse_report(GVM_REPORT)[0])
    p.add(Candidate("known_vulnerability", host="10.0.5.7", port=22, cves=["cve-2024-6387"],
                    source="nuclei", method="template", key="CVE-2024-6387", confidence=0.85))
    ssh = [f for f in p.all() if "CVE-2024-6387" in f.cves]
    assert len(ssh) == 1
    f = ssh[0]
    assert f.sources == ["version-rules", "openvas", "nuclei"] and f.port == 22 and len(f.fingerprint) == 24
    assert f.severity.cvss_vector.startswith("CVSS:3.1/AV:N/AC:H") and f.severity.cvss_score == 8.1
    assert {c["rule"] for c in p.correlations} == {"C1-same-fingerprint"}


def test_shared_cve_and_host_alias_merge():
    aliases = HostAliases()
    aliases.link("app.lab", "10.0.5.7")
    p = FindingsPipeline(aliases=aliases)
    p.add(Candidate("known_vulnerability", host="app.lab", port=80, cves=["CVE-2021-41773"], source="nuclei"))
    p.add(Candidate("known_vulnerability", host="10.0.5.7", port=80,
                    cves=["CVE-2021-41773", "CVE-2021-42013"], source="openvas"))
    assert len(p.all()) == 1
    f = p.all()[0]
    assert f.target.host == "app.lab" and f.cves == ["CVE-2021-41773", "CVE-2021-42013"]
    assert p.correlations[-1]["rule"] == "C2-shared-cve"


def test_generic_banner_note_is_superseded():
    p = FindingsPipeline()
    p.add(Candidate("outdated_software", host="h.lab", method="manual", note="banner"))
    p.add(Candidate("known_vulnerability", host="h.lab", port=22, cves=["CVE-2024-6387"], source="openvas"))
    p.add(Candidate("outdated_software", host="h.lab", method="manual", note="again"))
    assert [f.title for f in p.all()] == ["Known Vulnerability (CVE)"]
    assert sum(c["rule"] == "C4-generic-superseded" for c in p.correlations) == 2


def test_web_and_network_ports_line_up():
    a = identity(Candidate("known_vulnerability", host="h", url="https://h/x", cves=["CVE-2021-41773"]))
    b = identity(Candidate("known_vulnerability", host="h", port=443, cves=["CVE-2021-41773"]))
    assert a.fingerprint() == b.fingerprint()


# ------------------------------------------------------------ safe validation (stage 6)

def test_version_only_stays_suspected_until_corroborated(monkeypatch):
    p, v = FindingsPipeline(), SafeVerifier()
    monkeypatch.setattr("autopwn.recon.portscan.grab_banner", lambda h, port, **k: "SSH-2.0-OpenSSH_8.9p1")
    p.add(_ver())
    assert p.verify_all(v) == [] and p.suspected()[0].cves == ["CVE-2024-6387"]
    p.add(gvm.parse_report(GVM_REPORT)[0])                 # openvas agrees (independent source)
    promoted = p.verify_all(v)
    assert len(promoted) == 1 and promoted[0].status.value == "verified"


def test_two_version_only_sources_are_not_corroboration():
    p = FindingsPipeline()
    p.add(_ver())
    c = _ver()
    c.source = "banner"
    p.add(c)
    assert p.verify_all(SafeVerifier()) == []


def test_version_changed_since_scan(monkeypatch):
    monkeypatch.setattr("autopwn.recon.portscan.grab_banner", lambda h, port, **k: "SSH-2.0-OpenSSH_9.9p1")
    c = _ver()
    c.vdata["corroborated"] = True
    r = SafeVerifier().verify(c)
    assert not r.verified and "9.9p1" in r.note


def test_verifier_refuses_out_of_scope_before_any_traffic(monkeypatch):
    monkeypatch.setattr("socket.create_connection", lambda *a, **k: pytest.fail("contacted the host"))
    v = SafeVerifier(guard=guard(["app.lab"]))
    r = v.verify(Candidate("exposed_service", host="evil.example", method="protocol",
                           vdata={"port": 6379, "expect": "redis_version"}))
    assert not r.verified and "not in scope" in r.note


def test_config_recheck_runs_one_safe_script(monkeypatch):
    import autopwn.recon.runner as runner
    seen = {}

    def fake_run(binary, args, **kw):
        seen["args"] = args
        return CommandResult(ok=True, binary=binary, argv_redacted=[binary], stdout=NMAP_XML)
    monkeypatch.setattr(runner, "run", fake_run)
    monkeypatch.setattr(runner, "available", lambda b: True)
    cand = vulnscan.config_candidates(_surface())[0]
    r = SafeVerifier().verify(cand)
    assert r.verified and r.method == "config"
    assert seen["args"][seen["args"].index("--script") + 1] == "ftp-anon"


def test_ftp_anonymous_without_nmap_lists_nothing(monkeypatch):
    import ftplib

    import autopwn.recon.runner as runner
    log = []

    class FakeFTP:
        def connect(self, host, port, timeout):
            log.append("connect")

        def login(self, user, pw):
            log.append(("login", user))
            return "230 Login successful."

        def quit(self):
            log.append("quit")

        def __getattr__(self, name):                       # nlst/retr/... must never be used
            pytest.fail(f"FTP.{name} called")
    monkeypatch.setattr(runner, "available", lambda b: False)
    monkeypatch.setattr(ftplib, "FTP", FakeFTP)
    cand = vulnscan.config_candidates(_surface())[0]
    r = SafeVerifier().verify(cand)
    assert r.verified and log == ["connect", ("login", "anonymous"), "quit"]


def test_template_recheck_runs_only_that_template(monkeypatch):
    import autopwn.recon.runner as runner
    seen = {}

    def fake_run(binary, args, **kw):
        seen["args"] = args
        return CommandResult(ok=True, binary=binary, argv_redacted=[binary],
                             stdout='{"template-id": "git-config"}\n')
    monkeypatch.setattr(runner, "run", fake_run)
    monkeypatch.setattr(runner, "available", lambda b: True)
    c = Candidate("template_finding", host="app.lab", url="http://app.lab/.git/config", method="template",
                  key="git-config")
    assert SafeVerifier().verify(c).verified
    a = seen["args"]
    assert a[a.index("-id") + 1] == "git-config" and "dos" in a[a.index("-etags") + 1]


# ---------------------------------------------------------------- tools in a session

def _call(s, name, **args):
    return s.registry.dispatch(ToolCall("x", name, args), s.ctx)


def test_session_tools_are_scoped(make_session):
    s = make_session(targets=["127.0.0.0/30"])
    s.set_scope(authorized=True)
    for name in ("host_discovery", "port_scan", "greenbone_scan"):
        assert s.registry.get(name).scoped and s.registry.get(name).active, name
    assert s.registry.get("vuln_scan").scoped
    assert "not fully inside" in _call(s, "host_discovery", targets=["127.0.0.0/8"]).error
    assert "is a range" in _call(s, "port_scan", host="127.0.0.0/30").error
    assert "is a range" in _call(s, "network_scan", host="127.0.0.0/30").error
    r = _call(s, "host_discovery", targets=["127.0.0.0/30"], methods=["tcp"])
    assert r.ok and {h["address"] for h in r.data["alive"]} == {"127.0.0.1", "127.0.0.2"}
    assert s.target_model.get("127.0.0.1") is not None


def test_vuln_scan_and_greenbone_import_flow(make_session, tmp_path):
    s = make_session(targets=["10.0.5.0/24"])
    s.set_scope(authorized=True)
    assert "port_scan first" in _call(s, "vuln_scan", host="10.0.5.7").error or \
        "run recon first" in _call(s, "vuln_scan", host="10.0.5.7").error
    s.target_model.observe(_surface())
    r = _call(s, "vuln_scan", host="10.0.5.7")
    assert r.ok and r.data["count"] >= 4
    report = tmp_path / "gvm.xml"
    report.write_text(GVM_REPORT)
    r = _call(s, "greenbone_import", path=str(report))
    assert r.ok and "1 result(s) for out-of-scope hosts dropped" in r.content
    ssh = [f for f in s.pipeline.all() if "CVE-2024-6387" in f.cves]
    assert len(ssh) == 1 and ssh[0].sources == ["version-rules", "openvas"]
    log = _call(s, "correlation_log")
    assert any(c["rule"] == "C1-same-fingerprint" for c in log.data["correlations"])


# ---------------------------------------------------------------- stage 7 inputs

def test_known_exploited_reaches_risk_rules(tmp_path):
    from autopwn.report import ReportBuilder, ReportMeta
    p = FindingsPipeline()
    c = vulnscan.version_candidates(Surface(host="10.0.5.7", services=[
        Service(80, product="Apache httpd", version="2.4.49")]), vulnscan.load_rules())
    assert all(x.known_exploited for x in c)
    for x in c:
        x.method = "direct"
        p.add(x)
    p.verify_all(SafeVerifier())
    out = ReportBuilder(tmp_path).build(p.reportable(), ReportMeta(run_id="t"), formats=["json", "md"])
    md = (tmp_path / "report-t-technical.md").read_text()
    assert "R2-known-exploited" in md and "CVE-2021-42013" in md and out["json"]["ok"]
