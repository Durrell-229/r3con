"""Active and passive reconnaissance primitives for authorized engagements.

Everything here is dependency-free (standard library only) so the module works
offline and on a fresh install. Network-touching helpers accept explicit
timeouts and are always called through a scope-checked entry point.
"""
from __future__ import annotations

import concurrent.futures
import json
import random
import re
import socket
import ssl
import struct
import time
import urllib.error
import urllib.request
from typing import Any, Dict, Iterable, List, Optional

from .models import make_finding, redact_text, sort_findings, summarize_findings, utc_now
from .scope import Engagement, ensure_authorized

DEFAULT_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 143, 389, 443, 445, 587, 993, 995,
    1433, 1521, 2375, 3000, 3306, 3389, 5432, 5601, 5900, 6379, 7001,
    8000, 8080, 8081, 8443, 8888, 9000, 9200, 9300, 11211, 27017,
]
SENSITIVE_PORTS = {
    21: "FTP", 23: "Telnet", 2375: "Docker API", 3306: "MySQL", 3389: "RDP",
    5432: "PostgreSQL", 5601: "Kibana", 5900: "VNC", 6379: "Redis",
    9200: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB",
    8080: "HTTP alternate", 8888: "Jupyter", 9000: "Portainer/PHP-FPM",
}
DEFAULT_SUBDOMAINS = [
    "www", "api", "app", "admin", "portal", "dev", "staging", "test", "qa",
    "uat", "prod", "vpn", "mail", "webmail", "smtp", "ns1", "ns2", "dns",
    "git", "gitlab", "jenkins", "ci", "cd", "build", "jira", "confluence",
    "docs", "wiki", "status", "monitor", "grafana", "kibana", "metrics",
    "db", "mysql", "postgres", "redis", "mongo", "backup", "s3", "cdn",
    "assets", "static", "media", "files", "upload", "download", "internal",
    "intranet", "sso", "auth", "login", "id", "oauth", "saml", "ldap",
    "demo", "sandbox", "beta", "preview", "old", "legacy",
]
USER_AGENT = "dark-eye/8.0 (+authorized-security-assessment)"

_QTYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "MX": 15, "TXT": 16, "AAAA": 28}
_QCLASS_IN = 1


# --------------------------------------------------------------------------- DNS
def _encode_name(name: str) -> bytes:
    out = b""
    for label in name.rstrip(".").split("."):
        raw = label.encode("idna")
        if not raw or len(raw) > 63:
            raise ValueError("invalid DNS label: %r" % label)
        out += struct.pack("!B", len(raw)) + raw
    return out + b"\x00"


def _decode_name(packet: bytes, offset: int) -> tuple:
    labels: List[str] = []
    visited = 0
    next_offset = None
    while True:
        if offset >= len(packet):
            raise ValueError("truncated DNS name")
        length = packet[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0 == 0xC0:
            pointer = struct.unpack("!H", packet[offset:offset + 2])[0] & 0x3FFF
            if next_offset is None:
                next_offset = offset + 2
            visited += 1
            if visited > 16:
                raise ValueError("DNS compression loop")
            offset = pointer
            continue
        offset += 1
        labels.append(packet[offset:offset + length].decode("idna", errors="replace"))
        offset += length
    return ".".join(labels), next_offset if next_offset is not None else offset


def dns_query(name: str, qtype: str = "A", server: Optional[str] = None, timeout: float = 3.0) -> List[str]:
    """Minimal DNS resolver returning decoded record values.

    Supports A, AAAA, CNAME, NS, MX, TXT and SOA without third-party packages.
    """
    qtype = qtype.upper()
    if qtype not in _QTYPES:
        raise ValueError("unsupported DNS type: %s" % qtype)
    server = server or _system_resolver()
    query_id = random.randint(0, 0xFFFF)
    header = struct.pack("!HHHHHH", query_id, 0x0100, 1, 0, 0, 0)
    question = _encode_name(name) + struct.pack("!HH", _QTYPES[qtype], _QCLASS_IN)
    packet = header + question

    family = socket.AF_INET6 if ":" in server else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(packet, (server, 53))
        response, _ = sock.recvfrom(4096)
    finally:
        sock.close()

    if len(response) < 12:
        raise ValueError("short DNS response")
    rid, flags, qdcount, ancount = struct.unpack("!HHHH", response[:8])
    if rid != query_id:
        raise ValueError("DNS response id mismatch")
    rcode = flags & 0x000F
    if rcode == 3:
        return []
    if rcode != 0:
        raise ValueError("DNS error rcode=%d" % rcode)
    offset = 12
    for _ in range(qdcount):
        _, offset = _decode_name(response, offset)
        offset += 4

    values: List[str] = []
    for _ in range(ancount):
        _, offset = _decode_name(response, offset)
        rtype, _rclass, _ttl, rdlength = struct.unpack("!HHIH", response[offset:offset + 10])
        offset += 10
        rdata = response[offset:offset + rdlength]
        offset += rdlength
        if rtype == 1 and rdlength == 4:
            values.append(socket.inet_ntoa(rdata))
        elif rtype == 28 and rdlength == 16:
            values.append(socket.inet_ntop(socket.AF_INET6, rdata))
        elif rtype in (2, 5):
            values.append(_decode_name(response, offset - rdlength)[0])
        elif rtype == 15 and rdlength >= 3:
            preference = struct.unpack("!H", rdata[:2])[0]
            values.append("%d %s" % (preference, _decode_name(response, offset - rdlength + 2)[0]))
        elif rtype == 16:
            chunks, cursor = [], 0
            while cursor < len(rdata):
                size = rdata[cursor]
                cursor += 1
                chunks.append(rdata[cursor:cursor + size].decode("utf-8", errors="replace"))
                cursor += size
            values.append("".join(chunks))
        elif rtype == 6:
            primary, cursor = _decode_name(response, offset - rdlength)
            mailbox, cursor = _decode_name(response, cursor)
            values.append("SOA %s %s" % (primary, mailbox))
    return values


def _system_resolver() -> str:
    """Best-effort discovery of the system resolver (Windows + POSIX)."""
    candidates = []
    try:
        with open("/etc/resolv.conf", encoding="utf-8") as handle:
            for line in handle:
                if line.startswith("nameserver"):
                    candidates.append(line.split()[1])
    except OSError:
        pass
    if not candidates and hasattr(socket, "gethostbyname_ex"):
        candidates.append("8.8.8.8")
    return candidates[0] if candidates else "8.8.8.8"


def dns_enum(domain: str, timeout: float = 3.0, server: Optional[str] = None) -> Dict[str, Any]:
    """Collect common DNS records, degrading gracefully when UDP/53 is blocked."""
    records: Dict[str, Any] = {}
    errors: Dict[str, str] = {}
    for record_type in ("A", "AAAA", "CNAME", "NS", "MX", "TXT", "SOA"):
        if record_type in ("A", "AAAA"):
            try:
                records[record_type] = sorted({
                    item[4][0] for item in socket.getaddrinfo(domain, None, proto=socket.IPPROTO_TCP)
                })
                continue
            except OSError:
                pass
        try:
            values = dns_query(domain, record_type, server=server, timeout=timeout)
            if values:
                records[record_type] = values
        except (OSError, ValueError, socket.timeout) as exc:
            errors[record_type] = str(exc)
    records["_errors"] = errors
    return records


def reverse_dns(host: str, timeout: float = 3.0) -> Optional[str]:
    old = socket.getdefaulttimeout()
    try:
        socket.setdefaulttimeout(timeout)
        return socket.gethostbyaddr(host)[0]
    except (OSError, socket.herror):
        return None
    finally:
        socket.setdefaulttimeout(old)


def resolve_host(host: str, timeout: float = 3.0) -> Dict[str, Any]:
    old = socket.getdefaulttimeout()
    try:
        socket.setdefaulttimeout(timeout)
        infos = socket.getaddrinfo(host, None)
        addresses = sorted({info[4][0] for info in infos})
        return {"host": host, "addresses": addresses, "reverse": reverse_dns(host, timeout)}
    except OSError as exc:
        return {"host": host, "addresses": [], "error": str(exc)}
    finally:
        socket.setdefaulttimeout(old)


# ------------------------------------------------------------------------ ports
def _grab_banner(host: str, port: int, timeout: float) -> str:
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            try:
                sock.sendall(b"\r\n")
            except OSError:
                pass
            data = sock.recv(256)
            return data.decode("utf-8", errors="replace").strip()
    except OSError:
        return ""


def scan_port(host: str, port: int, timeout: float = 1.0, banner: bool = True) -> Optional[Dict[str, Any]]:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            info: Dict[str, Any] = {"port": port, "service": SENSITIVE_PORTS.get(port, "")}
            if banner:
                info["banner"] = _grab_banner(host, port, timeout)[:120]
            return info
    except OSError:
        return None


def tcp_scan(
    host: str,
    ports: Optional[Iterable[int]] = None,
    timeout: float = 1.0,
    concurrency: int = 100,
    banner: bool = True,
) -> List[Dict[str, Any]]:
    port_list = list(ports or DEFAULT_PORTS)
    workers = max(1, min(int(concurrency), len(port_list) or 1))
    results: List[Dict[str, Any]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(scan_port, host, port, timeout, banner): port for port in port_list}
        for future in concurrent.futures.as_completed(futures):
            item = future.result()
            if item:
                results.append(item)
    return sorted(results, key=lambda item: item["port"])


# ------------------------------------------------------------------- subdomains
def subdomain_enum(
    domain: str,
    wordlist: Optional[Iterable[str]] = None,
    timeout: float = 2.0,
    concurrency: int = 25,
) -> List[Dict[str, Any]]:
    words = list(wordlist or DEFAULT_SUBDOMAINS)
    found: List[Dict[str, Any]] = []

    def probe(label: str) -> Optional[Dict[str, Any]]:
        candidate = ("%s.%s" % (label, domain)).strip(".")
        try:
            infos = socket.getaddrinfo(candidate, None)
            addresses = sorted({info[4][0] for info in infos})
            return {"subdomain": candidate, "addresses": addresses}
        except OSError:
            return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(concurrency, len(words) or 1))) as pool:
        for item in pool.map(probe, words):
            if item:
                found.append(item)
    return sorted(found, key=lambda item: item["subdomain"])


def crtsh_subdomains(domain: str, timeout: float = 15.0) -> Dict[str, Any]:
    """Query certificate transparency (crt.sh). Requires egress."""
    url = "https://crt.sh/?q=%25.{}&output=json".format(domain)
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            payload = json.loads(response.read().decode("utf-8", errors="replace") or "[]")
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return {"status": "error", "error": str(exc), "subdomains": []}
    names = set()
    for row in payload:
        for name in str(row.get("name_value", "")).splitlines():
            name = name.strip().lower().lstrip("*.")
            if name.endswith("." + domain) or name == domain:
                names.add(name)
    return {"status": "ok", "subdomains": sorted(names)}


# ------------------------------------------------------------------------ HTTP
def _http_get(url: str, timeout: float = 8.0, headers: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    request = urllib.request.Request(url, headers=headers or {"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read(65536)
            return {
                "url": response.geturl(),
                "status": response.status,
                "headers": {key.lower(): value for key, value in response.headers.items()},
                "body": body.decode("utf-8", errors="replace"),
            }
    except urllib.error.HTTPError as exc:
        body = exc.read(65536)
        return {
            "url": url,
            "status": exc.code,
            "headers": {key.lower(): value for key, value in (exc.headers or {}).items()},
            "body": body.decode("utf-8", errors="replace"),
        }
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return {"url": url, "status": 0, "error": str(exc), "headers": {}, "body": ""}


def http_fingerprint(url: str, timeout: float = 8.0) -> Dict[str, Any]:
    result = _http_get(url, timeout=timeout)
    body = result.get("body", "")
    title = ""
    match = re.search(r"<title[^>]*>(.*?)</title>", body, re.IGNORECASE | re.DOTALL)
    if match:
        title = re.sub(r"\s+", " ", match.group(1)).strip()[:160]
    headers = result.get("headers", {})
    return {
        "url": result.get("url", url),
        "status": result.get("status", 0),
        "title": title,
        "server": headers.get("server", ""),
        "powered_by": headers.get("x-powered-by", ""),
        "content_type": headers.get("content-type", ""),
        "redirects_to": headers.get("location", ""),
        "error": result.get("error"),
    }


def tls_info(host: str, port: int = 443, timeout: float = 8.0) -> Dict[str, Any]:
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=host) as tls:
                cert = tls.getpeercert() or {}
                cipher = tls.cipher()
                return {
                    "status": "ok",
                    "protocol": tls.version(),
                    "cipher": cipher[0] if cipher else "",
                    "subject": dict(x[0] for x in cert.get("subject", [])),
                    "issuer": dict(x[0] for x in cert.get("issuer", [])),
                    "not_after": cert.get("notAfter", ""),
                }
    except (OSError, ssl.SSLError) as exc:
        return {"status": "error", "error": str(exc)}


# ---------------------------------------------------------------------- findings
_PORT_FINDING = {
    21: ("MEDIUM", "Plaintext FTP exposed"),
    23: ("HIGH", "Telnet management exposed"),
    2375: ("CRITICAL", "Unauthenticated Docker API exposed"),
    3306: ("HIGH", "Database port exposed (MySQL)"),
    3389: ("HIGH", "RDP exposed to the internet"),
    5432: ("HIGH", "Database port exposed (PostgreSQL)"),
    5601: ("HIGH", "Kibana exposed"),
    5900: ("HIGH", "VNC exposed"),
    6379: ("CRITICAL", "Redis exposed (often unauthenticated)"),
    9200: ("HIGH", "Elasticsearch exposed"),
    11211: ("CRITICAL", "Memcached exposed"),
    27017: ("CRITICAL", "MongoDB exposed"),
}


def recon_findings(
    target: str,
    dns: Dict[str, Any],
    ports: List[Dict[str, Any]],
    http: Optional[Dict[str, Any]] = None,
    subdomains: Optional[List[Dict[str, Any]]] = None,
    tls: Optional[Dict[str, Any]] = None,
) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    txt = " ".join(dns.get("TXT", [])).lower()
    for port_info in ports:
        port = port_info["port"]
        if port in _PORT_FINDING:
            severity, title = _PORT_FINDING[port]
        elif port in (80, 443, 8080, 8443):
            continue
        else:
            severity, title = "INFO", "Open TCP port %d" % port
        findings.append(make_finding(
            "open-port",
            title,
            severity=severity,
            description="TCP/%d is reachable on %s%s" % (
                port, target, " (%s)" % port_info["service"] if port_info.get("service") else ""),
            evidence={"port": port, "banner": port_info.get("banner", "")},
            recommendation="Restrict the port to trusted networks or place it behind an authenticated gateway.",
            target=target,
            location={"host": target, "port": port},
            attack=["T1046"],
            confidence=0.95,
        ))
    if dns.get("MX") and "v=spf1" not in txt:
        findings.append(make_finding(
            "missing-spf",
            "MX records without SPF policy",
            severity="LOW",
            description="The domain receives mail but no SPF record was found: sender spoofing is easier.",
            evidence={"mx": dns.get("MX", [])},
            recommendation="Publish an SPF record and enforce DMARC (p=reject).",
            target=target, location={"host": target}, cwe=["CWE-290"], attack=["T1585.002"],
            confidence=0.8,
        ))
    if dns.get("MX") and not any("v=dmarc1" in value.lower() for value in dns.get("_dmarc", [])):
        findings.append(make_finding(
            "missing-dmarc",
            "DMARC policy not detected",
            severity="LOW",
            description="_dmarc lookups returned no policy; combined with SPF gaps this enables spoofing.",
            recommendation="Publish a DMARC record starting at p=none, then move to p=reject.",
            target=target, location={"host": target}, cwe=["CWE-290"], attack=["T1585.002"],
            confidence=0.6,
        ))
    if http:
        server = http.get("server") or http.get("powered_by")
        if server:
            findings.append(make_finding(
                "server-disclosure",
                "Server technology disclosed",
                severity="INFO",
                description="HTTP responses disclose the backend technology (%s)." % server,
                evidence={"server": http.get("server"), "x_powered_by": http.get("powered_by")},
                recommendation="Remove or generalize Server and X-Powered-By headers.",
                target=target, location={"url": http.get("url", target)}, cwe=["CWE-200"],
                attack=["T1592.004"], confidence=0.7,
            ))
    if tls and tls.get("status") == "ok" and str(tls.get("protocol", "")).startswith(("TLSv1", "TLSv1.1", "SSL")):
        findings.append(make_finding(
            "weak-tls",
            "Legacy TLS protocol negotiated",
            severity="MEDIUM",
            description="The endpoint negotiated %s; deprecated protocols have known weaknesses." % tls.get("protocol"),
            recommendation="Disable TLS 1.0/1.1 and require TLS 1.2+ with modern ciphers.",
            target=target, location={"host": target, "port": 443}, cwe=["CWE-326"],
            attack=["T1040"], confidence=0.8,
        ))
    for item in subdomains or []:
        findings.append(make_finding(
            "subdomain",
            "Subdomain discovered: %s" % item["subdomain"],
            severity="INFO",
            description="%s resolves to %s" % (item["subdomain"], ", ".join(item.get("addresses", []))),
            evidence=item,
            target=target, location={"host": item["subdomain"]}, attack=["T1590.002"],
            confidence=0.9,
        ))
    return sort_findings(findings)


# ------------------------------------------------------------------- entrypoint
def run_recon(
    target: str,
    *,
    engagement: Optional[Engagement] = None,
    ports: Optional[Iterable[int]] = None,
    scan_ports: bool = True,
    enumerate_subdomains: bool = False,
    subdomain_wordlist: Optional[Iterable[str]] = None,
    timeout: float = 1.0,
    concurrency: int = 100,
    include_tls: bool = True,
) -> Dict[str, Any]:
    """Run a scope-checked recon pass and return a result envelope."""
    warnings = ensure_authorized(engagement, target, "recon")
    host = re.sub(r"^https?://", "", str(target)).split("/")[0].split(":")[0]
    resolved = resolve_host(host)
    addresses = resolved.get("addresses") or [host]
    primary = addresses[0]

    dns = dns_enum(host)
    try:
        dmarc = dns_query("_dmarc." + host, "TXT")
        if dmarc:
            dns["_dmarc"] = dmarc
    except (OSError, ValueError, socket.timeout):
        pass

    port_results: List[Dict[str, Any]] = []
    if scan_ports:
        port_results = tcp_scan(primary, ports, timeout=timeout, concurrency=concurrency)

    subdomains: List[Dict[str, Any]] = []
    if enumerate_subdomains:
        subdomains = subdomain_enum(host, subdomain_wordlist, timeout=timeout, concurrency=concurrency)

    http = None
    tls = None
    if any(item["port"] in (80, 8080) for item in port_results):
        http = http_fingerprint("http://" + host, timeout=8.0)
    elif any(item["port"] in (443, 8443) for item in port_results):
        http = http_fingerprint("https://" + host, timeout=8.0)
    if include_tls and any(item["port"] in (443, 8443) for item in port_results):
        tls = tls_info(host, 443, timeout=8.0)

    findings = recon_findings(host, dns, port_results, http, subdomains, tls)
    return {
        "schema_version": "2.1",
        "status": "ok",
        "tool": "dark-eye-redteam-recon",
        "timestamp": utc_now(),
        "target": host,
        "engagement": engagement.name if engagement else None,
        "warnings": warnings,
        "resolved": resolved,
        "dns": {key: value for key, value in dns.items()},
        "ports": port_results,
        "http": http,
        "tls": tls,
        "subdomains": subdomains,
        "findings": findings,
        "finding_summary": summarize_findings(findings),
        "evidence_preview": redact_text(json.dumps(findings[:3], default=str)),
    }
