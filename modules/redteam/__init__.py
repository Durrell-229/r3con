"""dark-eye red-team modules.

Public API::

    from modules.redteam import Engagement, run_recon, probe, render, build

All active functions accept an optional :class:`Engagement`; when supplied, the
target is validated against the scope before any network traffic is emitted.
"""
from __future__ import annotations

from .models import (
    SEVERITIES,
    finding_id,
    make_finding,
    normalize_severity,
    redact_secret,
    redact_text,
    sort_findings,
    summarize_findings,
    utc_now,
)
from .scope import (
    Engagement,
    ScopeViolation,
    delete_engagement,
    ensure_authorized,
    engagements_dir,
    list_engagements,
    load_engagement,
    normalize_target,
)
from .recon import (
    DEFAULT_PORTS,
    DEFAULT_SUBDOMAINS,
    dns_enum,
    dns_query,
    http_fingerprint,
    recon_findings,
    resolve_host,
    run_recon,
    subdomain_enum,
    tcp_scan,
    tls_info,
)
from .webprobe import probe
from .payloads import (
    ENCODERS,
    PAYLOADS,
    encode,
    get_payloads,
    list_categories,
    render as render_payloads,
    search_payloads,
    waf_bypass_variants,
    wordlist,
)
from . import mitre
from .opsec import (
    OpsecProfile,
    RateLimiter,
    check as opsec_check,
    jitter_sleep,
    redact_headers,
    rotate_user_agent,
    safe_artifact_name,
)
from .report import build as build_report, render as render_report, save as save_report

__all__ = [
    "SEVERITIES",
    "DEFAULT_PORTS",
    "DEFAULT_SUBDOMAINS",
    "ENCODERS",
    "PAYLOADS",
    "Engagement",
    "OpsecProfile",
    "RateLimiter",
    "ScopeViolation",
    "build_report",
    "delete_engagement",
    "dns_enum",
    "dns_query",
    "encode",
    "engagements_dir",
    "ensure_authorized",
    "finding_id",
    "get_payloads",
    "http_fingerprint",
    "jitter_sleep",
    "list_categories",
    "list_engagements",
    "load_engagement",
    "make_finding",
    "mitre",
    "normalize_severity",
    "normalize_target",
    "opsec_check",
    "probe",
    "recon_findings",
    "redact_headers",
    "redact_secret",
    "redact_text",
    "render_payloads",
    "render_report",
    "resolve_host",
    "rotate_user_agent",
    "run_recon",
    "safe_artifact_name",
    "save_report",
    "search_payloads",
    "sort_findings",
    "subdomain_enum",
    "summarize_findings",
    "tcp_scan",
    "tls_info",
    "utc_now",
    "waf_bypass_variants",
    "wordlist",
]
