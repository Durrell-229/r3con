"""Shared finding helpers for the dark-eye red-team modules.

The red-team modules intentionally use plain dictionaries that follow the
project-wide finding contract (``core.result_schema``) so reports, JSON output
and the existing CLI helpers all keep working together.
"""
from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List

SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
SEVERITY_WEIGHT = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}
_SEVERITY_ALIASES = {
    "CRIT": "CRITICAL",
    "MED": "MEDIUM",
    "MODERATE": "MEDIUM",
    "INFORMATIONAL": "INFO",
}


def normalize_severity(value: Any) -> str:
    """Return one of the five canonical severities."""
    text = str(value or "INFO").strip().upper()
    text = _SEVERITY_ALIASES.get(text, text)
    return text if text in SEVERITIES else "INFO"


def utc_now() -> str:
    """ISO-8601 UTC timestamp with a ``Z`` suffix."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def finding_id(finding: Dict[str, Any]) -> str:
    """Deterministic short id derived from type/target/location."""
    location = finding.get("location") or {}
    basis = "|".join(
        str(part or "")
        for part in (
            finding.get("type"),
            finding.get("target"),
            location.get("url") or location.get("host") or location.get("path"),
            location.get("port"),
        )
    )
    return hashlib.sha256(basis.encode("utf-8")).hexdigest()[:12]


def make_finding(
    kind: str,
    title: str,
    *,
    severity: str = "INFO",
    description: str = "",
    evidence: Any = None,
    recommendation: str = "",
    target: str = "",
    location: Dict[str, Any] = None,
    cwe: Iterable[str] = None,
    attack: Iterable[str] = None,
    confidence: float = 0.6,
    status: str = "observation",
    references: Iterable[str] = None,
    **extra: Any,
) -> Dict[str, Any]:
    """Build a normalized red-team finding.

    ``kind`` is the machine-readable finding type (e.g. ``open-port``) while
    ``title`` is the human-readable summary used in reports.
    """
    finding: Dict[str, Any] = {
        "type": kind,
        "finding_type": kind,
        "title": title,
        "severity": normalize_severity(severity),
        "description": description or title,
        "target": target,
        "location": dict(location or {}),
        "confidence": max(0.0, min(1.0, float(confidence))),
        "status": status,
        "tool": "dark-eye",
        "tool_version": extra.pop("tool_version", None),
        "references": {
            "cwe": list(cwe or []),
            "attack": list(attack or []),
            "ref": list(references or []),
        },
        "recommendation": recommendation,
        "evidence": evidence,
        "timestamp": utc_now(),
    }
    finding.update(extra)
    finding["id"] = finding_id(finding)
    return finding


def sort_findings(findings: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(
        findings,
        key=lambda f: (-SEVERITY_WEIGHT.get(normalize_severity(f.get("severity")), 0), str(f.get("type"))),
    )


def summarize_findings(findings: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    items = list(findings)
    counts = {sev: 0 for sev in SEVERITIES}
    kinds: Dict[str, int] = {}
    attack: Dict[str, int] = {}
    for item in items:
        counts[normalize_severity(item.get("severity"))] += 1
        kind = str(item.get("type") or "unknown")
        kinds[kind] = kinds.get(kind, 0) + 1
        for technique in ((item.get("references") or {}).get("attack") or []):
            attack[technique] = attack.get(technique, 0) + 1
    risk = 0.0
    if items:
        risk = sum(SEVERITY_WEIGHT[normalize_severity(f.get("severity"))] for f in items) / (len(items) * 5) * 100
    return {
        "total": len(items),
        "by_severity": counts,
        "by_type": kinds,
        "attack_techniques": attack,
        "risk_score": round(risk, 1),
    }


def redact_secret(value: str, keep: int = 4) -> str:
    """Mask a secret while keeping a short prefix for report correlation."""
    if not value:
        return ""
    text = str(value)
    if len(text) <= keep:
        return "*" * len(text)
    return text[:keep] + "*" * max(4, len(text) - keep)


_TOKEN_PATTERNS = [
    re.compile(r"(?i)(authorization:\s*bearer\s+)[A-Za-z0-9._\-+/=]+"),
    re.compile(r"(?i)((?:api[_-]?key|token|secret|password|passwd|pwd)\s*[=:]\s*)[^\s&'\"]+"),
    re.compile(r"(?i)([?&](?:token|key|secret|password|sig|signature)=)[^&\s]+"),
]


def redact_text(text: str) -> str:
    """Redact common secret shapes from logs and evidence."""
    if not text:
        return ""
    redacted = str(text)
    for pattern in _TOKEN_PATTERNS:
        redacted = pattern.sub(lambda m: m.group(1) + redact_secret(m.group(2)), redacted)
    return redacted
