"""A compact MITRE ATT&CK mapping used by dark-eye reports.

Only enterprise techniques relevant to external red-team work are included.
The identifiers are stable and can be exported as-is into SARIF, JIRA or a
client deliverable.
"""
from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional

TACTICS = [
    ("reconnaissance", "Reconnaissance"),
    ("resource-development", "Resource Development"),
    ("initial-access", "Initial Access"),
    ("execution", "Execution"),
    ("persistence", "Persistence"),
    ("privilege-escalation", "Privilege Escalation"),
    ("defense-evasion", "Defense Evasion"),
    ("credential-access", "Credential Access"),
    ("discovery", "Discovery"),
    ("lateral-movement", "Lateral Movement"),
    ("collection", "Collection"),
    ("command-and-control", "Command and Control"),
    ("exfiltration", "Exfiltration"),
    ("impact", "Impact"),
]

TECHNIQUES: Dict[str, Dict[str, str]] = {
    "T1595": {"name": "Active Scanning", "tactic": "reconnaissance", "url": "https://attack.mitre.org/techniques/T1595/"},
    "T1595.001": {"name": "Scanning IP Blocks", "tactic": "reconnaissance", "url": "https://attack.mitre.org/techniques/T1595/001/"},
    "T1595.002": {"name": "Vulnerability Scanning", "tactic": "reconnaissance", "url": "https://attack.mitre.org/techniques/T1595/002/"},
    "T1592": {"name": "Gather Victim Host Information", "tactic": "reconnaissance", "url": "https://attack.mitre.org/techniques/T1592/"},
    "T1592.002": {"name": "Software", "tactic": "reconnaissance", "url": "https://attack.mitre.org/techniques/T1592/002/"},
    "T1592.004": {"name": "Client Configurations", "tactic": "reconnaissance", "url": "https://attack.mitre.org/techniques/T1592/004/"},
    "T1590": {"name": "Gather Victim Network Information", "tactic": "reconnaissance", "url": "https://attack.mitre.org/techniques/T1590/"},
    "T1590.002": {"name": "DNS", "tactic": "reconnaissance", "url": "https://attack.mitre.org/techniques/T1590/002/"},
    "T1590.005": {"name": "IP Addresses", "tactic": "reconnaissance", "url": "https://attack.mitre.org/techniques/T1590/005/"},
    "T1593": {"name": "Search Open Websites/Domains", "tactic": "reconnaissance", "url": "https://attack.mitre.org/techniques/T1593/"},
    "T1594": {"name": "Search Victim-Owned Websites", "tactic": "reconnaissance", "url": "https://attack.mitre.org/techniques/T1594/"},
    "T1589": {"name": "Gather Victim Identity Information", "tactic": "reconnaissance", "url": "https://attack.mitre.org/techniques/T1589/"},
    "T1589.001": {"name": "Credentials", "tactic": "reconnaissance", "url": "https://attack.mitre.org/techniques/T1589/001/"},
    "T1589.002": {"name": "Email Addresses", "tactic": "reconnaissance", "url": "https://attack.mitre.org/techniques/T1589/002/"},
    "T1583.001": {"name": "Domains", "tactic": "resource-development", "url": "https://attack.mitre.org/techniques/T1583/001/"},
    "T1585.002": {"name": "Email Accounts", "tactic": "resource-development", "url": "https://attack.mitre.org/techniques/T1585/002/"},
    "T1587.001": {"name": "Malware", "tactic": "resource-development", "url": "https://attack.mitre.org/techniques/T1587/001/"},
    "T1566": {"name": "Phishing", "tactic": "initial-access", "url": "https://attack.mitre.org/techniques/T1566/"},
    "T1566.001": {"name": "Spearphishing Attachment", "tactic": "initial-access", "url": "https://attack.mitre.org/techniques/T1566/001/"},
    "T1566.002": {"name": "Spearphishing Link", "tactic": "initial-access", "url": "https://attack.mitre.org/techniques/T1566/002/"},
    "T1190": {"name": "Exploit Public-Facing Application", "tactic": "initial-access", "url": "https://attack.mitre.org/techniques/T1190/"},
    "T1133": {"name": "External Remote Services", "tactic": "initial-access", "url": "https://attack.mitre.org/techniques/T1133/"},
    "T1078": {"name": "Valid Accounts", "tactic": "initial-access", "url": "https://attack.mitre.org/techniques/T1078/"},
    "T1059": {"name": "Command and Scripting Interpreter", "tactic": "execution", "url": "https://attack.mitre.org/techniques/T1059/"},
    "T1059.004": {"name": "Unix Shell", "tactic": "execution", "url": "https://attack.mitre.org/techniques/T1059/004/"},
    "T1059.007": {"name": "JavaScript", "tactic": "execution", "url": "https://attack.mitre.org/techniques/T1059/007/"},
    "T1203": {"name": "Exploitation for Client Execution", "tactic": "execution", "url": "https://attack.mitre.org/techniques/T1203/"},
    "T1505.003": {"name": "Web Shell", "tactic": "persistence", "url": "https://attack.mitre.org/techniques/T1505/003/"},
    "T1136.001": {"name": "Local Account", "tactic": "persistence", "url": "https://attack.mitre.org/techniques/T1136/001/"},
    "T1098": {"name": "Account Manipulation", "tactic": "persistence", "url": "https://attack.mitre.org/techniques/T1098/"},
    "T1547": {"name": "Boot or Logon Autostart Execution", "tactic": "persistence", "url": "https://attack.mitre.org/techniques/T1547/"},
    "T1053.003": {"name": "Cron", "tactic": "persistence", "url": "https://attack.mitre.org/techniques/T1053/003/"},
    "T1068": {"name": "Exploitation for Privilege Escalation", "tactic": "privilege-escalation", "url": "https://attack.mitre.org/techniques/T1068/"},
    "T1548": {"name": "Abuse Elevation Control Mechanism", "tactic": "privilege-escalation", "url": "https://attack.mitre.org/techniques/T1548/"},
    "T1070": {"name": "Indicator Removal", "tactic": "defense-evasion", "url": "https://attack.mitre.org/techniques/T1070/"},
    "T1070.004": {"name": "File Deletion", "tactic": "defense-evasion", "url": "https://attack.mitre.org/techniques/T1070/004/"},
    "T1027": {"name": "Obfuscated Files or Information", "tactic": "defense-evasion", "url": "https://attack.mitre.org/techniques/T1027/"},
    "T1562.001": {"name": "Disable or Modify Tools", "tactic": "defense-evasion", "url": "https://attack.mitre.org/techniques/T1562/001/"},
    "T1110": {"name": "Brute Force", "tactic": "credential-access", "url": "https://attack.mitre.org/techniques/T1110/"},
    "T1040": {"name": "Network Sniffing", "tactic": "credential-access", "url": "https://attack.mitre.org/techniques/T1040/"},
    "T1110.003": {"name": "Password Spraying", "tactic": "credential-access", "url": "https://attack.mitre.org/techniques/T1110/003/"},
    "T1003": {"name": "OS Credential Dumping", "tactic": "credential-access", "url": "https://attack.mitre.org/techniques/T1003/"},
    "T1552": {"name": "Unsecured Credentials", "tactic": "credential-access", "url": "https://attack.mitre.org/techniques/T1552/"},
    "T1552.001": {"name": "Credentials In Files", "tactic": "credential-access", "url": "https://attack.mitre.org/techniques/T1552/001/"},
    "T1550.001": {"name": "Application Access Token", "tactic": "credential-access", "url": "https://attack.mitre.org/techniques/T1550/001/"},
    "T1046": {"name": "Network Service Discovery", "tactic": "discovery", "url": "https://attack.mitre.org/techniques/T1046/"},
    "T1018": {"name": "Remote System Discovery", "tactic": "discovery", "url": "https://attack.mitre.org/techniques/T1018/"},
    "T1087": {"name": "Account Discovery", "tactic": "discovery", "url": "https://attack.mitre.org/techniques/T1087/"},
    "T1087.002": {"name": "Domain Account", "tactic": "discovery", "url": "https://attack.mitre.org/techniques/T1087/002/"},
    "T1082": {"name": "System Information Discovery", "tactic": "discovery", "url": "https://attack.mitre.org/techniques/T1082/"},
    "T1083": {"name": "File and Directory Discovery", "tactic": "discovery", "url": "https://attack.mitre.org/techniques/T1083/"},
    "T1021": {"name": "Remote Services", "tactic": "lateral-movement", "url": "https://attack.mitre.org/techniques/T1021/"},
    "T1021.001": {"name": "Remote Desktop Protocol", "tactic": "lateral-movement", "url": "https://attack.mitre.org/techniques/T1021/001/"},
    "T1021.004": {"name": "SSH", "tactic": "lateral-movement", "url": "https://attack.mitre.org/techniques/T1021/004/"},
    "T1005": {"name": "Data from Local System", "tactic": "collection", "url": "https://attack.mitre.org/techniques/T1005/"},
    "T1071": {"name": "Application Layer Protocol", "tactic": "command-and-control", "url": "https://attack.mitre.org/techniques/T1071/"},
    "T1071.001": {"name": "Web Protocols", "tactic": "command-and-control", "url": "https://attack.mitre.org/techniques/T1071/001/"},
    "T1573": {"name": "Encrypted Channel", "tactic": "command-and-control", "url": "https://attack.mitre.org/techniques/T1573/"},
    "T1090": {"name": "Proxy", "tactic": "command-and-control", "url": "https://attack.mitre.org/techniques/T1090/"},
    "T1041": {"name": "Exfiltration Over C2 Channel", "tactic": "exfiltration", "url": "https://attack.mitre.org/techniques/T1041/"},
    "T1567": {"name": "Exfiltration Over Web Service", "tactic": "exfiltration", "url": "https://attack.mitre.org/techniques/T1567/"},
    "T1485": {"name": "Data Destruction", "tactic": "impact", "url": "https://attack.mitre.org/techniques/T1485/"},
    "T1486": {"name": "Data Encrypted for Impact", "tactic": "impact", "url": "https://attack.mitre.org/techniques/T1486/"},
    "T1499": {"name": "Endpoint Denial of Service", "tactic": "impact", "url": "https://attack.mitre.org/techniques/T1499/"},
}

# Finding type (or prefix before '-') -> techniques.
FINDING_MAP: Dict[str, List[str]] = {
    "open-port": ["T1046", "T1595.001"],
    "server-disclosure": ["T1592.002"],
    "subdomain": ["T1590.002"],
    "missing-spf": ["T1585.002"],
    "missing-dmarc": ["T1585.002"],
    "weak-tls": ["T1040"] if "T1040" in TECHNIQUES else ["T1573"],
    "security-header": ["T1592.002"],
    "cors": ["T1190"],
    "cookie": ["T1550.001"],
    "directory-listing": ["T1083"],
    "exposed-path": ["T1594"],
    "http-method": ["T1190"],
    "xss": ["T1059.007", "T1190"],
    "sqli": ["T1190"],
    "ssrf": ["T1190", "T1552"],
    "lfi": ["T1005", "T1083"],
    "ssti": ["T1190", "T1059"],
    "xxe": ["T1005", "T1190"],
    "command-injection": ["T1059"],
    "open-redirect": ["T1566.002"],
    "nosqli": ["T1190"],
    "ldap-injection": ["T1190", "T1087.002"],
    "jwt": ["T1550.001"],
    "credential": ["T1552.001", "T1589.001"],
}


def technique(identifier: str) -> Optional[Dict[str, Any]]:
    """Look up a technique by id (case-insensitive)."""
    key = str(identifier or "").strip().upper()
    if not key.startswith("T") and key.isdigit():
        key = "T" + key
    data = TECHNIQUES.get(key)
    if not data:
        return None
    return {"id": key, **data}


def search(query: str) -> List[Dict[str, Any]]:
    needle = str(query or "").strip().lower()
    results = []
    for identifier, data in TECHNIQUES.items():
        if not needle or needle in identifier.lower() or needle in data["name"].lower() or needle in data["tactic"]:
            results.append({"id": identifier, **data})
    return sorted(results, key=lambda item: item["id"])


def for_finding(kind: str) -> List[Dict[str, Any]]:
    """Return the techniques mapped to a finding type."""
    key = str(kind or "").lower()
    ids = FINDING_MAP.get(key)
    if ids is None:
        for candidate, values in FINDING_MAP.items():
            if key.startswith(candidate + "-") or key.startswith(candidate + "_"):
                ids = values
                break
    return [technique(item) for item in (ids or []) if technique(item)]


def matrix() -> Dict[str, List[Dict[str, Any]]]:
    grouped: Dict[str, List[Dict[str, Any]]] = {key: [] for key, _ in TACTICS}
    for identifier, data in sorted(TECHNIQUES.items()):
        grouped.setdefault(data["tactic"], []).append({"id": identifier, **data})
    return grouped


def coverage(findings: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    """Compute ATT&CK coverage from a list of findings."""
    used: Dict[str, int] = {}
    for item in findings:
        references = item.get("references") or {}
        for identifier in references.get("attack") or []:
            used[identifier] = used.get(identifier, 0) + 1
    by_tactic: Dict[str, int] = {key: 0 for key, _ in TACTICS}
    for identifier in used:
        data = TECHNIQUES.get(identifier)
        if data:
            by_tactic[data["tactic"]] += 1
    return {
        "total_techniques": len(used),
        "techniques": [{"id": key, **TECHNIQUES[key], "count": used[key]}
                       for key in sorted(used) if key in TECHNIQUES],
        "by_tactic": by_tactic,
        "unmapped": sorted(key for key in used if key not in TECHNIQUES),
    }


def tactic_name(key: str) -> str:
    return dict(TACTICS).get(key, key)
