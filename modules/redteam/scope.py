"""Engagement scope management and rules-of-engagement enforcement.

Every active red-team action in dark-eye can be bound to an :class:`Engagement`.
The scope matcher understands plain domains (including subdomains), wildcards,
URLs, single IPs and CIDR ranges. Anything that is not explicitly in scope is
refused — there is no "allow all" fallback.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
from dataclasses import asdict, dataclass, field, fields
from datetime import date
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import urlsplit

from .models import utc_now

SCOPE_FILE_VERSION = 1
DEFAULT_ACTIONS = ["recon", "webprobe"]


class ScopeViolation(Exception):
    """Raised when a target is outside the authorized engagement scope."""


def dark_eye_home() -> Path:
    override = os.environ.get("DARK_EYE_HOME")
    return Path(override).expanduser() if override else Path.home() / ".dark-eye"


def engagements_dir() -> Path:
    return dark_eye_home() / "engagements"


def _slug(value: str) -> str:
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", value.strip()).strip("-")
    return slug or "engagement"


def normalize_target(value: str) -> Tuple[str, Optional[int]]:
    """Extract a comparable host and optional port from a target string."""
    text = str(value or "").strip()
    if not text:
        return "", None
    if "://" in text:
        parsed = urlsplit(text)
        host, port = parsed.hostname or "", parsed.port
    else:
        parsed = urlsplit("//" + text)
        host = parsed.hostname or text
        try:
            port = parsed.port
        except ValueError:
            port = None
    return host.strip("[]").lower().rstrip("."), port


def _match_host(pattern: str, host: str) -> bool:
    pattern = pattern.lower().rstrip(".")
    host = host.lower().rstrip(".")
    if pattern.startswith("*."):
        suffix = pattern[2:]
        return host == suffix or host.endswith("." + suffix)
    return host == pattern or host.endswith("." + pattern)


def _match_entry(entry: str, host: str, port: Optional[int], raw: str) -> bool:
    entry = entry.strip()
    if not entry:
        return False
    lowered = entry.lower()

    cidr = lowered[5:] if lowered.startswith("cidr:") else lowered
    if "/" in cidr and re.match(r"^[0-9a-fA-F:.]+/\d{1,3}$", cidr):
        try:
            network = ipaddress.ip_network(cidr, strict=False)
            candidates = [host]
            if raw and raw != host:
                candidates.append(normalize_target(raw)[0])
            for candidate in candidates:
                try:
                    if ipaddress.ip_address(candidate) in network:
                        return True
                except ValueError:
                    continue
            return False
        except ValueError:
            return False

    if "://" in entry:
        entry_host, entry_port = normalize_target(entry)
        if entry_host and _match_host(entry_host, host):
            return port is None or entry_port is None or port == entry_port
        return False

    if lowered.count(":") == 1:
        entry_host, entry_port_text = lowered.rsplit(":", 1)
        if entry_port_text.isdigit():
            return _match_host(entry_host, host) and (port is None or port == int(entry_port_text))

    return _match_host(lowered, host)


@dataclass
class Engagement:
    """Authorized engagement definition."""

    name: str
    client: str = ""
    authorized_by: str = ""
    start_date: str = ""
    end_date: str = ""
    in_scope: List[str] = field(default_factory=list)
    out_of_scope: List[str] = field(default_factory=list)
    allowed_actions: List[str] = field(default_factory=lambda: list(DEFAULT_ACTIONS))
    notes: str = ""
    created_at: str = field(default_factory=utc_now)

    # ------------------------------------------------------------------ scope
    def _matches(self, entries: Iterable[str], target: str) -> List[str]:
        host, port = normalize_target(target)
        if not host:
            return []
        return [entry for entry in entries if _match_entry(entry, host, port, target)]

    def scope_reason(self, target: str) -> Tuple[bool, str]:
        """Return ``(allowed, human_reason)`` for a target."""
        host, _ = normalize_target(target)
        if not host:
            return False, "empty target"
        if not self.in_scope:
            return False, "engagement has no in-scope entry"
        denied = self._matches(self.out_of_scope, target)
        if denied:
            return False, "target matches out-of-scope entry: %s" % denied[0]
        allowed = self._matches(self.in_scope, target)
        if allowed:
            return True, "target matches in-scope entry: %s" % allowed[0]
        return False, "target is not covered by any in-scope entry"

    def is_in_scope(self, target: str) -> bool:
        return self.scope_reason(target)[0]

    def assert_in_scope(self, target: str, action: Optional[str] = None) -> None:
        allowed, reason = self.scope_reason(target)
        if not allowed:
            raise ScopeViolation("target %r refused: %s" % (target, reason))
        if action and self.allowed_actions and action not in self.allowed_actions:
            raise ScopeViolation(
                "action %r is not authorized for engagement %r (allowed: %s)"
                % (action, self.name, ", ".join(self.allowed_actions))
            )

    def expiry_warning(self, today: Optional[date] = None) -> Optional[str]:
        """Return a warning when the engagement is expired or expiring soon."""
        if not self.end_date:
            return None
        try:
            end = date.fromisoformat(self.end_date)
        except ValueError:
            return "end_date %r is not ISO-8601 (YYYY-MM-DD)" % self.end_date
        current = today or date.today()
        delta = (end - current).days
        if delta < 0:
            return "engagement expired %d day(s) ago (%s)" % (abs(delta), self.end_date)
        if delta <= 7:
            return "engagement expires in %d day(s) (%s)" % (delta, self.end_date)
        return None

    # -------------------------------------------------------------- lifecycle
    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["version"] = SCOPE_FILE_VERSION
        return data

    def save(self, directory: Optional[Path] = None) -> Path:
        directory = Path(directory) if directory else engagements_dir()
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / ("%s.json" % _slug(self.name))
        path.write_text(json.dumps(self.to_dict(), indent=2, ensure_ascii=False), encoding="utf-8")
        return path

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Engagement":
        known = {item.name for item in fields(cls)}
        payload = {key: value for key, value in (data or {}).items() if key in known}
        engagement = cls(**payload)
        engagement.in_scope = [str(x) for x in (payload.get("in_scope") or [])]
        engagement.out_of_scope = [str(x) for x in (payload.get("out_of_scope") or [])]
        if not engagement.allowed_actions:
            engagement.allowed_actions = list(DEFAULT_ACTIONS)
        return engagement

    @classmethod
    def load(cls, path: Path) -> "Engagement":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls.from_dict(data)


def load_engagement(path_or_name: Optional[str]) -> Optional[Engagement]:
    """Load an engagement from a JSON path, a stored name, or return ``None``."""
    if not path_or_name:
        return None
    candidate = Path(path_or_name).expanduser()
    if candidate.is_file():
        return Engagement.load(candidate)
    stored = engagements_dir() / ("%s.json" % _slug(str(path_or_name)))
    if stored.is_file():
        return Engagement.load(stored)
    raise FileNotFoundError("engagement not found: %s" % path_or_name)


def list_engagements(directory: Optional[Path] = None) -> List[Dict[str, Any]]:
    directory = Path(directory) if directory else engagements_dir()
    if not directory.is_dir():
        return []
    items = []
    for path in sorted(directory.glob("*.json")):
        try:
            engagement = Engagement.load(path)
        except (OSError, ValueError, TypeError):
            continue
        items.append({"path": str(path), "engagement": engagement})
    return items


def delete_engagement(name: str, directory: Optional[Path] = None) -> bool:
    directory = Path(directory) if directory else engagements_dir()
    path = directory / ("%s.json" % _slug(name))
    if path.is_file():
        path.unlink()
        return True
    return False


def ensure_authorized(engagement: Optional[Engagement], target: str, action: Optional[str] = None) -> List[str]:
    """Validate ``target`` and return a list of non-fatal warnings.

    Raises :class:`ScopeViolation` when the target is not authorized.
    """
    warnings: List[str] = []
    if engagement is None:
        warnings.append("no engagement bound: run only against systems you are authorized to test")
        return warnings
    engagement.assert_in_scope(target, action)
    message = engagement.expiry_warning()
    if message:
        warnings.append(message)
    return warnings
