"""Client-facing red-team report builder (Markdown-first, JSON-exportable)."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from . import mitre
from .models import SEVERITIES, normalize_severity, redact_text, sort_findings, summarize_findings, utc_now
from .scope import Engagement

DISCLAIMER = (
    "This assessment was performed under the rules of engagement agreed with the client. "
    "Findings describe observations made at a point in time and must be validated before "
    "being treated as production defects."
)


def _severity_badge(severity: str) -> str:
    return {
        "CRITICAL": "![critical](https://img.shields.io/badge/-CRITICAL-b91c1c?style=flat-square)",
        "HIGH": "![high](https://img.shields.io/badge/-HIGH-ea580c?style=flat-square)",
        "MEDIUM": "![medium](https://img.shields.io/badge/-MEDIUM-ca8a04?style=flat-square)",
        "LOW": "![low](https://img.shields.io/badge/-LOW-15803d?style=flat-square)",
        "INFO": "![info](https://img.shields.io/badge/-INFO-0369a1?style=flat-square)",
    }.get(severity, "")


def _table(headers: List[str], rows: Iterable[Iterable[Any]]) -> str:
    lines = ["| " + " | ".join(headers) + " |", "|" + "|".join(["---"] * len(headers)) + "|"]
    for row in rows:
        lines.append("| " + " | ".join(str(cell if cell is not None else "") for cell in row) + " |")
    return "\n".join(lines)


def _finding_section(index: int, finding: Dict[str, Any]) -> str:
    severity = normalize_severity(finding.get("severity"))
    references = finding.get("references") or {}
    lines = [
        "### %d. %s %s" % (index, _severity_badge(severity), finding.get("title") or finding.get("type")),
        "",
        "- **ID**: `%s`" % finding.get("id", ""),
        "- **Type**: `%s`" % finding.get("type", ""),
        "- **Severity**: %s" % severity,
        "- **Confidence**: %.0f%%" % (float(finding.get("confidence", 0)) * 100),
        "- **Target**: `%s`" % (finding.get("target") or "-"),
    ]
    location = finding.get("location") or {}
    if location:
        rendered = ", ".join("%s=%s" % (key, value) for key, value in location.items() if value)
        lines.append("- **Location**: %s" % rendered)
    lines.extend(["", finding.get("description") or "", ""])
    if references.get("cwe"):
        lines.append("- **CWE**: %s" % ", ".join(references["cwe"]))
    if references.get("attack"):
        mapped = []
        for identifier in references["attack"]:
            data = mitre.technique(identifier)
            mapped.append("%s (%s)" % (identifier, data["name"]) if data else identifier)
        lines.append("- **ATT&CK**: %s" % ", ".join(mapped))
    if finding.get("evidence") not in (None, "", {}, []):
        evidence = json.dumps(finding["evidence"], indent=2, ensure_ascii=False, default=str)
        lines.extend(["", "**Evidence**", "", "```json", redact_text(evidence)[:4000], "```"])
    if finding.get("recommendation"):
        lines.extend(["", "**Recommendation**: %s" % finding["recommendation"]])
    lines.append("")
    return "\n".join(lines)


def build(
    engagement: Optional[Engagement],
    findings: Iterable[Dict[str, Any]],
    *,
    opsec: Optional[Dict[str, Any]] = None,
    timeline: Optional[List[Dict[str, Any]]] = None,
    analyst: str = "",
    title: Optional[str] = None,
) -> Dict[str, Any]:
    """Build the structured report payload."""
    items = sort_findings(findings)
    summary = summarize_findings(items)
    name = engagement.name if engagement else "ad-hoc engagement"
    report = {
        "tool": "dark-eye",
        "version": "8.0.0",
        "generated_at": utc_now(),
        "title": title or "Red Team Assessment — %s" % name,
        "engagement": engagement.to_dict() if engagement else None,
        "analyst": analyst,
        "findings": items,
        "summary": summary,
        "mitre": mitre.coverage(items),
        "opsec": opsec,
        "timeline": timeline or [],
        "disclaimer": DISCLAIMER,
    }
    report["markdown"] = render(report)
    return report


def render(report: Dict[str, Any]) -> str:
    engagement = report.get("engagement") or {}
    summary = report.get("summary") or {}
    counts = summary.get("by_severity", {})
    lines: List[str] = [
        "# %s" % report.get("title", "Red Team Assessment"),
        "",
        "> **Classification**: Confidential — client and engagement team only  ",
        "> **Generated**: %s  " % report.get("generated_at", ""),
        "> **Tool**: dark-eye %s" % report.get("version", ""),
        "",
    ]
    if engagement:
        lines.extend([
            "## Engagement",
            "",
            _table(
                ["Field", "Value"],
                [
                    ("Client", engagement.get("client") or "-"),
                    ("Engagement", engagement.get("name") or "-"),
                    ("Authorized by", engagement.get("authorized_by") or "-"),
                    ("Window", "%s → %s" % (engagement.get("start_date") or "?", engagement.get("end_date") or "?")),
                    ("Allowed actions", ", ".join(engagement.get("allowed_actions") or []) or "-"),
                    ("Analyst", report.get("analyst") or "-"),
                ],
            ),
            "",
            "### Scope",
            "",
            "**In scope**",
            "",
        ])
        for entry in engagement.get("in_scope") or []:
            lines.append("- `%s`" % entry)
        if engagement.get("out_of_scope"):
            lines.extend(["", "**Out of scope**", ""])
            for entry in engagement.get("out_of_scope") or []:
                lines.append("- `%s`" % entry)
        if engagement.get("notes"):
            lines.extend(["", "**Notes**: %s" % engagement["notes"]])
        lines.append("")

    lines.extend([
        "## Executive summary",
        "",
        "%d finding(s) were identified. Overall risk score: **%s/100**."
        % (summary.get("total", 0), summary.get("risk_score", 0)),
        "",
        _table(
            ["Severity", "Count"],
            [(severity, counts.get(severity, 0)) for severity in SEVERITIES],
        ),
        "",
    ])
    top = [item for item in report.get("findings", []) if normalize_severity(item.get("severity")) in ("CRITICAL", "HIGH")][:5]
    if top:
        lines.extend(["**Most significant observations**", ""])
        for item in top:
            lines.append("- **%s** — %s" % (normalize_severity(item.get("severity")), item.get("title") or item.get("type")))
        lines.append("")

    coverage = report.get("mitre") or {}
    if coverage.get("techniques"):
        lines.extend([
            "## MITRE ATT&CK coverage",
            "",
            _table(
                ["Technique", "Name", "Tactic", "Findings"],
                [
                    (item["id"], item["name"], mitre.tactic_name(item["tactic"]), item.get("count", 0))
                    for item in coverage["techniques"]
                ],
            ),
            "",
        ])

    lines.extend([
        "## Methodology",
        "",
        "1. **Scoping & authorization** — rules of engagement, in/out-of-scope inventory, allowed actions.",
        "2. **Passive reconnaissance** — DNS, certificate transparency, public exposure review.",
        "3. **Active reconnaissance** — service discovery, HTTP fingerprinting, TLS inspection.",
        "4. **Attack-surface analysis** — security headers, CORS, cookie flags, exposed paths, methods.",
        "5. **Validation** — manual confirmation of each observation before reporting.",
        "6. **Reporting & cleanup** — evidence packaging, remediation guidance, artifact removal.",
        "",
        "## Findings",
        "",
    ])
    findings = report.get("findings") or []
    if not findings:
        lines.extend(["No findings were recorded for this engagement.", ""])
    for index, finding in enumerate(findings, 1):
        lines.append(_finding_section(index, finding))

    lines.extend(["## Remediation roadmap", ""])
    immediate = [item for item in findings if normalize_severity(item.get("severity")) == "CRITICAL"]
    short_term = [item for item in findings if normalize_severity(item.get("severity")) == "HIGH"]
    medium = [item for item in findings if normalize_severity(item.get("severity")) in ("MEDIUM", "LOW")]
    for label, group in (("Immediate (0–7 days)", immediate), ("Short term (30 days)", short_term), ("Planned (90 days)", medium)):
        lines.extend(["### %s" % label, ""])
        if not group:
            lines.extend(["- No items.", ""])
            continue
        for item in group:
            lines.append("- [ ] %s — %s" % (item.get("title") or item.get("type"), item.get("recommendation") or "Review and remediate."))
        lines.append("")

    opsec = report.get("opsec")
    if opsec:
        lines.extend([
            "## OPSEC annex",
            "",
            "Score: **%s/100** (grade %s)." % (opsec.get("score"), opsec.get("grade")),
            "",
            _table(
                ["Control", "Status", "Detail"],
                [(item["control"], item["status"], item["detail"]) for item in opsec.get("controls", [])],
            ),
            "",
        ])

    timeline = report.get("timeline") or []
    if timeline:
        lines.extend([
            "## Timeline",
            "",
            _table(["Timestamp", "Action", "Target"], [
                (item.get("timestamp", ""), item.get("action", ""), item.get("target", "")) for item in timeline
            ]),
            "",
        ])

    lines.extend([
        "## Disclaimer",
        "",
        report.get("disclaimer", DISCLAIMER),
        "",
    ])
    return "\n".join(lines)


def save(report: Dict[str, Any], path: str, fmt: str = "md") -> Path:
    output = Path(path).expanduser()
    output.parent.mkdir(parents=True, exist_ok=True)
    if fmt == "json":
        payload = {key: value for key, value in report.items() if key != "markdown"}
        output.write_text(json.dumps(payload, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    else:
        output.write_text(report.get("markdown", render(report)), encoding="utf-8")
    return output
