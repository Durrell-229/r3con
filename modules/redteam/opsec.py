"""Operational security guardrails for red-team engagements.

The checks are deliberately opinionated: they encode the minimum hygiene a
professional engagement should satisfy (authorization, attribution, traffic
shape, evidence handling, cleanup). They are advisory by default and can be
exported into the final report as an OPSEC annex.
"""
from __future__ import annotations

import os
import random
import re
import time
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional

from .models import redact_text, utc_now
from .scope import Engagement

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
]

STATUS_WEIGHT = {"ok": 1.0, "warn": 0.5, "fail": 0.0}


@dataclass
class OpsecProfile:
    """Declared operating conditions for the engagement."""

    proxy: str = ""
    user_agent: str = ""
    rotate_user_agent: bool = True
    max_requests_per_second: float = 5.0
    jitter_ms: int = 250
    request_logging: bool = True
    evidence_redaction: bool = True
    evidence_encrypted: bool = False
    artifacts_dir: str = ""
    cleanup_script: str = ""
    source_host: str = ""
    notes: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Optional[Dict[str, Any]]) -> "OpsecProfile":
        return cls(**{key: value for key, value in (data or {}).items() if key in cls.__dataclass_fields__})


def _control(name: str, status: str, detail: str, recommendation: str = "") -> Dict[str, str]:
    return {
        "control": name,
        "status": status,
        "detail": detail,
        "recommendation": recommendation or ("" if status == "ok" else detail),
    }


def check(profile: Optional[OpsecProfile] = None, engagement: Optional[Engagement] = None) -> Dict[str, Any]:
    """Evaluate OPSEC controls and return a scored checklist."""
    profile = profile or OpsecProfile()
    controls: List[Dict[str, str]] = []

    if engagement is None:
        controls.append(_control(
            "authorization", "fail",
            "No engagement file bound to the session.",
            "Create an engagement with `dark-eye redteam scope new` and pass --engagement.",
        ))
    else:
        detail = "Engagement %r authorized by %r." % (engagement.name, engagement.authorized_by or "unknown")
        controls.append(_control("authorization", "ok" if engagement.in_scope else "warn", detail,
                                 "Populate the in-scope list."))
        expiry = engagement.expiry_warning()
        if expiry:
            controls.append(_control("authorization-window", "fail" if "expired" in expiry else "warn", expiry))
        if not engagement.authorized_by:
            controls.append(_control(
                "written-authorization", "warn",
                "No authorized_by value recorded.",
                "Store the signatory name and the signed rules-of-engagement reference.",
            ))

    controls.append(_control(
        "attribution-plane", "ok" if profile.proxy else "warn",
        "Egress proxy: %s" % profile.proxy if profile.proxy else "No proxy configured; the tester's real IP may be logged.",
        "Route active traffic through the agreed jump host / VPN.",
    ))
    controls.append(_control(
        "user-agent", "ok" if profile.user_agent else "warn",
        "Fixed User-Agent configured." if profile.user_agent else "No dedicated User-Agent set.",
        "Use a stable, identifiable User-Agent unless stealth is explicitly in scope.",
    ))
    rate_ok = 0 < float(profile.max_requests_per_second) <= 10
    controls.append(_control(
        "request-rate", "ok" if rate_ok else "warn",
        "Max %.1f req/s." % profile.max_requests_per_second,
        "Keep active probing below 10 req/s unless the RoE allows stress testing.",
    ))
    controls.append(_control(
        "jitter", "ok" if profile.jitter_ms >= 100 else "warn",
        "Jitter: %d ms." % profile.jitter_ms,
        "Add at least 100 ms of jitter between active requests.",
    ))
    controls.append(_control(
        "request-logging", "ok" if profile.request_logging else "warn",
        "Request logging enabled." if profile.request_logging else "Request logging disabled.",
        "Log method, URL, timestamp and status for every active request.",
    ))
    controls.append(_control(
        "evidence-redaction", "ok" if profile.evidence_redaction else "fail",
        "Secret redaction enabled." if profile.evidence_redaction else "Evidence is stored unredacted.",
        "Redact cookies, bearer tokens, API keys and PII before archiving.",
    ))
    controls.append(_control(
        "evidence-encryption", "ok" if profile.evidence_encrypted else "warn",
        "Evidence encrypted at rest." if profile.evidence_encrypted else "Evidence is not encrypted at rest.",
        "Encrypt evidence archives and restrict access to the engagement team.",
    ))
    controls.append(_control(
        "artifact-storage", "ok" if profile.artifacts_dir else "warn",
        "Artifacts directory declared: %s" % profile.artifacts_dir if profile.artifacts_dir
        else "No artifacts directory declared.",
        "Keep all artifacts inside a dedicated, access-controlled directory.",
    ))
    controls.append(_control(
        "cleanup", "ok" if profile.cleanup_script else "warn",
        "Cleanup script declared: %s" % profile.cleanup_script if profile.cleanup_script
        else "No cleanup procedure declared.",
        "Document removal of accounts, implants, uploads and test data.",
    ))
    if profile.source_host:
        controls.append(_control("source-host", "ok", "Source host: %s" % profile.source_host))
    else:
        controls.append(_control("source-host", "warn", "Source host not recorded.",
                                 "Record the source host/IP used for the engagement."))

    score = sum(STATUS_WEIGHT[item["status"]] for item in controls) / len(controls) * 100
    return {
        "schema_version": "2.1",
        "status": "ok",
        "tool": "dark-eye-redteam-opsec",
        "timestamp": utc_now(),
        "score": round(score, 1),
        "grade": "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 55 else "D",
        "counts": {
            "ok": sum(1 for item in controls if item["status"] == "ok"),
            "warn": sum(1 for item in controls if item["status"] == "warn"),
            "fail": sum(1 for item in controls if item["status"] == "fail"),
        },
        "controls": controls,
    }


# --------------------------------------------------------------------- helpers
def jitter_sleep(profile: OpsecProfile, base_seconds: float = 0.0) -> float:
    """Sleep a jittered delay and return the elapsed delay (convenient for tests)."""
    delay = max(0.0, base_seconds) + random.uniform(0, max(0, profile.jitter_ms)) / 1000.0
    if delay:
        time.sleep(delay)
    return delay


class RateLimiter:
    """Simple token-bucket style limiter (requests per second)."""

    def __init__(self, max_per_second: float = 5.0):
        self.min_interval = 1.0 / max(0.1, float(max_per_second))
        self._last = 0.0

    def wait(self) -> float:
        now = time.monotonic()
        elapsed = now - self._last
        delay = max(0.0, self.min_interval - elapsed)
        if delay:
            time.sleep(delay)
        self._last = time.monotonic()
        return delay


def rotate_user_agent(profile: OpsecProfile) -> str:
    if profile.user_agent and not profile.rotate_user_agent:
        return profile.user_agent
    return profile.user_agent or random.choice(USER_AGENTS)


def redact_headers(headers: Dict[str, str]) -> Dict[str, str]:
    sensitive = {"authorization", "cookie", "set-cookie", "x-api-key", "proxy-authorization"}
    return {
        key: ("<redacted>" if key.lower() in sensitive else redact_text(str(value)))
        for key, value in (headers or {}).items()
    }


def safe_artifact_name(value: str, fallback: str = "artifact") -> str:
    name = re.sub(r"[^A-Za-z0-9._-]+", "_", str(value or "").strip()).strip("._")
    return name[:120] or fallback
