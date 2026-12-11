"""Parse nmap's XML output (-oX -): hosts, addresses, MACs, ports, service
fingerprints, CPEs and NSE script output. Pure parsing, no execution."""
from __future__ import annotations

import xml.etree.ElementTree as ET
from dataclasses import dataclass, field

from .target_model import Service


@dataclass
class NmapHost:
    address: str
    status: str = "unknown"            # up | down
    reason: str = ""                   # echo-reply, arp-response, syn-ack, ...
    hostname: str = ""
    mac: str = ""
    vendor: str = ""
    services: list[Service] = field(default_factory=list)
    os_cpe: list[str] = field(default_factory=list)


def parse(xml_text: str) -> list[NmapHost]:
    if not (xml_text or "").strip():
        return []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return []
    hosts: list[NmapHost] = []
    for h in root.iter("host"):
        st = h.find("status")
        ip, mac, vendor = "", "", ""
        for a in h.findall("address"):
            kind = a.get("addrtype", "")
            if kind in ("ipv4", "ipv6") and not ip:
                ip = a.get("addr", "")
            elif kind == "mac":
                mac, vendor = a.get("addr", ""), a.get("vendor", "")
        if not ip:
            continue
        hn = h.find("hostnames/hostname")
        host = NmapHost(address=ip, status=st.get("state", "unknown") if st is not None else "unknown",
                        reason=st.get("reason", "") if st is not None else "",
                        hostname=hn.get("name", "") if hn is not None else "", mac=mac, vendor=vendor)
        for p in h.findall("ports/port"):
            state = p.find("state")
            if state is None or state.get("state") != "open":
                continue
            svc = p.find("service")
            product = svc.get("product", "") if svc is not None else ""
            version = " ".join(x for x in ((svc.get("version", "") if svc is not None else ""),
                                           (svc.get("extrainfo", "") if svc is not None else "")) if x)
            cpes = [c.text.strip() for c in (svc.findall("cpe") if svc is not None else []) if c.text]
            scripts = {s.get("id", ""): (s.get("output", "") or "").strip()[:2000] for s in p.findall("script")}
            name = svc.get("name", "") if svc is not None else ""
            if svc is not None and svc.get("tunnel") == "ssl" and name in ("http", ""):
                name = "https"
            host.services.append(Service(
                port=int(p.get("portid", "0")), proto=p.get("protocol", "tcp"), name=name,
                version=(svc.get("version", "") if svc is not None else ""), product=product,
                banner=" ".join(x for x in (product, version) if x)[:200], cpe=cpes, scripts=scripts))
        host.os_cpe = [c.text.strip() for c in h.findall("os/osmatch/osclass/cpe") if c.text]
        hosts.append(host)
    return hosts
