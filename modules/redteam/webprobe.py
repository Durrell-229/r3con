"""Non-destructive web attack-surface checks for authorized engagements.

The probes only issue GET/OPTIONS/TRACE requests to well-known paths and never
attempt exploitation. Each observation is returned as a normalized finding with
severity, CWE and ATT&CK references.
"""
from __future__ import annotations

import re
import urllib.error
import urllib.request
from typing import Any, Dict, Iterable, List, Optional
from urllib.parse import urljoin, urlsplit

from .models import make_finding, sort_findings, summarize_findings, utc_now
from .recon import USER_AGENT, tls_info
from .scope import Engagement, ensure_authorized

SECURITY_HEADERS = {
    "strict-transport-security": ("HIGH", "HSTS missing", "Browsers may downgrade HTTPS to HTTP."),
    "content-security-policy": ("MEDIUM", "Content-Security-Policy missing", "No mitigation against injected script execution."),
    "x-content-type-options": ("LOW", "X-Content-Type-Options missing", "MIME sniffing can turn uploads into script execution."),
    "referrer-policy": ("LOW", "Referrer-Policy missing", "URLs and tokens may leak through the Referer header."),
    "permissions-policy": ("LOW", "Permissions-Policy missing", "Browser features are not restricted."),
}

EXPOSED_PATHS = [
    ("/.git/HEAD", "git-repository", "ref: refs/"),
    ("/.env", "environment-file", "="),
    ("/.env.backup", "environment-file", "="),
    ("/.DS_Store", "ds-store", "Bud1"),
    ("/server-status", "apache-status", "Apache Server Status"),
    ("/actuator/env", "spring-actuator", "propertySources"),
    ("/actuator/health", "spring-actuator", "status"),
    ("/swagger-ui/index.html", "swagger-ui", "swagger"),
    ("/v2/api-docs", "swagger-spec", "swagger"),
    ("/api/swagger.json", "swagger-spec", "swagger"),
    ("/phpinfo.php", "phpinfo", "PHP Version"),
    ("/backup.zip", "backup-archive", "PK\x03\x04"),
    ("/config.php.bak", "backup-source", "<?php"),
    ("/console", "management-console", "login"),
    ("/.well-known/security.txt", "security-txt", "Contact:"),
]

METHODS_PROBE = ["OPTIONS", "TRACE"]


def _request(
    url: str,
    method: str = "GET",
    headers: Optional[Dict[str, str]] = None,
    timeout: float = 8.0,
    size: int = 8192,
) -> Dict[str, Any]:
    request_headers = {"User-Agent": USER_AGENT, "Accept": "*/*"}
    request_headers.update(headers or {})
    request = urllib.request.Request(url, headers=request_headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read(size)
            return {
                "status": response.status,
                "headers": {key.lower(): value for key, value in response.headers.items()},
                "body": body.decode("utf-8", errors="replace"),
                "url": response.geturl(),
                "error": None,
            }
    except urllib.error.HTTPError as exc:
        body = exc.read(size) if exc.fp else b""
        return {
            "status": exc.code,
            "headers": {key.lower(): value for key, value in (exc.headers or {}).items()},
            "body": body.decode("utf-8", errors="replace"),
            "url": url,
            "error": None,
        }
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return {"status": 0, "headers": {}, "body": "", "url": url, "error": str(exc)}


def _cookie_flags(set_cookie: str) -> Dict[str, bool]:
    lowered = set_cookie.lower()
    return {
        "secure": "secure" in lowered,
        "httponly": "httponly" in lowered,
        "samesite": "samesite" in lowered,
    }


def _header_findings(url: str, headers: Dict[str, str], target: str) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    for name, (severity, title, why) in SECURITY_HEADERS.items():
        if name in headers:
            continue
        if name == "strict-transport-security" and not url.startswith("https://"):
            severity = "INFO"
        findings.append(make_finding(
            "security-header",
            title,
            severity=severity,
            description="%s Response header %r is absent." % (why, name),
            evidence={"header": name, "url": url},
            recommendation="Add %s at the edge/reverse proxy." % name,
            target=target, location={"url": url},
            cwe=["CWE-693"], attack=["T1592.002"], confidence=0.95,
        ))
    if "x-frame-options" not in headers and "frame-ancestors" not in headers.get("content-security-policy", "").lower():
        findings.append(make_finding(
            "security-header",
            "Clickjacking protection missing",
            severity="MEDIUM",
            description="Neither X-Frame-Options nor CSP frame-ancestors restricts framing.",
            recommendation="Send X-Frame-Options: DENY or CSP frame-ancestors 'none'.",
            target=target, location={"url": url}, cwe=["CWE-1021"], attack=["T1189"],
            confidence=0.9,
        ))
    for set_cookie in headers.get("set-cookie", "").split(","):
        if not set_cookie.strip():
            continue
        flags = _cookie_flags(set_cookie)
        if not flags["secure"] or not flags["httponly"]:
            findings.append(make_finding(
                "cookie-flags",
                "Cookie without Secure/HttpOnly flags",
                severity="MEDIUM",
                description="A session-like cookie lacks Secure and/or HttpOnly attributes.",
                evidence={"cookie_flags": flags},
                recommendation="Set Secure; HttpOnly; SameSite=Lax (or Strict) on session cookies.",
                target=target, location={"url": url}, cwe=["CWE-1004", "CWE-614"],
                attack=["T1550.001"], confidence=0.85,
            ))
    return findings


def _cors_probe(url: str, timeout: float, target: str) -> List[Dict[str, Any]]:
    canary = "https://dark-eye-canary.example"
    response = _request(url, headers={"Origin": canary}, timeout=timeout)
    headers = response.get("headers", {})
    allow_origin = headers.get("access-control-allow-origin", "")
    allow_creds = headers.get("access-control-allow-credentials", "").lower() == "true"
    if allow_origin == "*" and allow_creds:
        severity = "HIGH"
    elif allow_origin in ("*", canary) or allow_origin.endswith("dark-eye-canary.example"):
        severity = "HIGH" if allow_creds else "MEDIUM"
    else:
        return []
    return [make_finding(
        "cors",
        "Permissive CORS policy",
        severity=severity,
        description="The endpoint reflects an arbitrary Origin (%s) with credentials=%s."
                    % (allow_origin or "(reflected)", allow_creds),
        evidence={"allow_origin": allow_origin, "allow_credentials": allow_creds},
        recommendation="Validate Origin against an explicit allowlist and never combine '*' with credentials.",
        target=target, location={"url": url}, cwe=["CWE-942"], attack=["T1190"],
        confidence=0.8,
    )]


def _methods_probe(url: str, timeout: float, target: str) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    response = _request(url, method="OPTIONS", timeout=timeout)
    headers = response.get("headers", {})
    allowed = headers.get("allow", "") or headers.get("access-control-allow-methods", "")
    if allowed:
        methods = {item.strip().upper() for item in allowed.split(",") if item.strip()}
        dangerous = methods & {"PUT", "DELETE", "PATCH", "TRACE", "CONNECT"}
        if dangerous:
            findings.append(make_finding(
                "http-method",
                "Dangerous HTTP methods advertised",
                severity="LOW",
                description="OPTIONS advertises: %s" % ", ".join(sorted(dangerous)),
                evidence={"allowed": sorted(methods)},
                recommendation="Disable unused verbs at the reverse proxy and enforce authorization per route.",
                target=target, location={"url": url}, cwe=["CWE-650"], attack=["T1190"],
                confidence=0.7,
            ))
    trace = _request(url, method="TRACE", timeout=timeout)
    if trace.get("status") == 200 and "TRACE" in trace.get("body", "").upper():
        findings.append(make_finding(
            "http-method",
            "HTTP TRACE enabled",
            severity="MEDIUM",
            description="The server answers TRACE with the request echoed (Cross-Site Tracing risk).",
            recommendation="Disable TRACE at the web server.",
            target=target, location={"url": url}, cwe=["CWE-693"], attack=["T1190"],
            confidence=0.85,
        ))
    return findings


def _exposed_paths(base_url: str, timeout: float, target: str) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    for path, kind, signature in EXPOSED_PATHS:
        url = urljoin(base_url.rstrip("/") + "/", path.lstrip("/"))
        response = _request(url, timeout=timeout, size=4096)
        status = response.get("status", 0)
        body = response.get("body", "")
        if status not in (200, 401, 403):
            continue
        if status in (401, 403):
            severity = "INFO"
            title = "Protected endpoint reachable: %s" % path
        elif signature.lower() in body.lower():
            severity = "HIGH" if kind in ("environment-file", "git-repository", "backup-archive", "backup-source") else "MEDIUM"
            title = "Exposed %s: %s" % (kind, path)
        else:
            continue
        findings.append(make_finding(
            "exposed-path",
            title,
            severity=severity,
            description="%s returned HTTP %d at %s (matched %s)." % (path, status, url, kind),
            evidence={"path": path, "status": status, "signature": signature},
            recommendation="Remove the resource from the web root or require authentication.",
            target=target, location={"url": url, "path": path}, cwe=["CWE-538", "CWE-200"],
            attack=["T1594", "T1552.001"] if severity == "HIGH" else ["T1594"],
            confidence=0.9 if severity != "INFO" else 0.6,
        ))
    return findings


def _directory_listing(url: str, body: str, target: str) -> List[Dict[str, Any]]:
    if not re.search(r"<title>\s*Index of /", body, re.IGNORECASE):
        return []
    return [make_finding(
        "directory-listing",
        "Directory listing enabled",
        severity="MEDIUM",
        description="The web server renders an automatic index for this directory.",
        evidence={"url": url},
        recommendation="Disable autoindex and serve explicit files only.",
        target=target, location={"url": url}, cwe=["CWE-548"], attack=["T1083"],
        confidence=0.95,
    )]


def _https_redirect(url: str, timeout: float, target: str) -> List[Dict[str, Any]]:
    parsed = urlsplit(url)
    if parsed.scheme != "http":
        return []
    https_url = "https://" + parsed.netloc + (parsed.path or "/")
    response = _request(https_url, timeout=timeout)
    if response.get("error"):
        return []
    return [make_finding(
        "security-header",
        "HTTP endpoint reachable without forced HTTPS",
        severity="LOW",
        description="The cleartext endpoint did not redirect to HTTPS.",
        evidence={"http_url": url, "https_status": response.get("status")},
        recommendation="Redirect all HTTP traffic to HTTPS and enable HSTS.",
        target=target, location={"url": url}, cwe=["CWE-319"], attack=["T1040"],
        confidence=0.7,
    )]


def probe(
    url: str,
    *,
    engagement: Optional[Engagement] = None,
    extra_paths: Optional[Iterable[str]] = None,
    timeout: float = 8.0,
    include_tls: bool = True,
) -> Dict[str, Any]:
    """Run the web attack-surface probe and return findings."""
    warnings = ensure_authorized(engagement, url, "webprobe")
    if "://" not in url:
        url = "https://" + url
    parsed = urlsplit(url)
    target = parsed.hostname or url

    base = _request(url, timeout=timeout)
    findings: List[Dict[str, Any]] = []
    if base.get("error"):
        return {
            "schema_version": "2.1",
            "status": "error",
            "tool": "dark-eye-redteam-web",
            "timestamp": utc_now(),
            "target": target,
            "url": url,
            "engagement": engagement.name if engagement else None,
            "error": base["error"],
            "warnings": warnings,
            "findings": [],
            "finding_summary": summarize_findings([]),
        }

    findings.extend(_header_findings(url, base.get("headers", {}), target))
    findings.extend(_cors_probe(url, timeout, target))
    findings.extend(_methods_probe(url, timeout, target))
    findings.extend(_directory_listing(url, base.get("body", ""), target))
    findings.extend(_https_redirect(url, timeout, target))

    if extra_paths:
        for path in extra_paths:
            response = _request(urljoin(url.rstrip("/") + "/", str(path).lstrip("/")), timeout=timeout, size=4096)
            if response.get("status") in (200, 401, 403):
                findings.append(make_finding(
                    "exposed-path",
                    "Reachable custom path: %s" % path,
                    severity="INFO" if response["status"] in (401, 403) else "LOW",
                    description="%s returned HTTP %d." % (path, response["status"]),
                    evidence={"path": path, "status": response["status"]},
                    recommendation="Confirm this resource is intended to be public.",
                    target=target, location={"url": url, "path": path}, attack=["T1594"],
                    confidence=0.6,
                ))
    findings.extend(_exposed_paths(url, timeout, target))

    tls_data = None
    if include_tls and parsed.scheme == "https":
        tls_data = tls_info(target, parsed.port or 443, timeout=timeout)
        if tls_data.get("status") == "ok" and str(tls_data.get("protocol", "")).startswith(("TLSv1", "TLSv1.1", "SSL")):
            findings.append(make_finding(
                "weak-tls",
                "Legacy TLS protocol",
                severity="MEDIUM",
                description="Negotiated %s." % tls_data.get("protocol"),
                evidence=tls_data,
                recommendation="Require TLS 1.2+ and disable deprecated ciphers.",
                target=target, location={"host": target, "port": parsed.port or 443},
                cwe=["CWE-326"], attack=["T1040"], confidence=0.85,
            ))

    findings = sort_findings(findings)
    return {
        "schema_version": "2.1",
        "status": "ok",
        "tool": "dark-eye-redteam-web",
        "timestamp": utc_now(),
        "target": target,
        "url": url,
        "engagement": engagement.name if engagement else None,
        "warnings": warnings,
        "http_status": base.get("status"),
        "headers": base.get("headers", {}),
        "tls": tls_data,
        "findings": findings,
        "finding_summary": summarize_findings(findings),
    }
