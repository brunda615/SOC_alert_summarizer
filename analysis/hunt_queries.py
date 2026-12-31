"""Deterministic hunt query generator (Wazuh/OpenSearch, Sigma-lite YAML) and IOC defanging."""

from __future__ import annotations

import re
from typing import Any, Iterable, Mapping


def defang_ioc(value: str, ioc_type: str = "") -> str:
    """Safely defang an IP, domain, or URL for sharing in tickets/reports.

    Examples:
        ``198.51.100.77`` -> ``198[.]51[.]100[.]77``
        ``evil.example`` -> ``evil[.]example``
    """
    raw = str(value or "").strip()
    if not raw:
        return ""
    norm_type = ioc_type.strip().lower()
    if norm_type in {"hash", "username", "filepath"}:
        return raw
    defanged = re.sub(r"^https://", "hxxps://", raw, flags=re.IGNORECASE)
    defanged = re.sub(r"^http://", "hxxp://", defanged, flags=re.IGNORECASE)
    if norm_type in {"ip", "domain"} or re.search(r"\.[A-Za-z0-9]", defanged):
        defanged = defanged.replace(".", "[.]")
    return defanged


def defang_iocs_map(iocs: Mapping[str, Iterable[str]]) -> dict[str, list[str]]:
    """Return a copy of an IOC dictionary with network indicators safely defanged."""
    return {
        str(ioc_type): [defang_ioc(str(val), str(ioc_type)) for val in (vals or [])]
        for ioc_type, vals in iocs.items()
    }


def _escape_query_term(value: str) -> str:
    return str(value).replace("\\", "\\\\").replace('"', '\\"').strip()


def generate_wazuh_query(record: Mapping[str, Any]) -> str:
    """Build a read-only Wazuh / OpenSearch (Lucene/KQL) hunting query for similar alerts."""
    clauses: list[str] = []
    rule_id = str(record.get("rule_id") or "").strip()
    src_ip = str(record.get("src_ip") or "").strip()
    host = str(record.get("host") or "").strip()
    user = str(record.get("user") or "").strip()
    iocs = record.get("iocs") or {}

    if rule_id:
        clauses.append(f'rule.id: "{_escape_query_term(rule_id)}"')
    if src_ip:
        clauses.append(f'data.srcip: "{_escape_query_term(src_ip)}"')
    if host:
        clauses.append(f'agent.name: "{_escape_query_term(host)}"')
    if user:
        clauses.append(
            f'(data.dstuser: "{_escape_query_term(user)}" OR data.win.eventdata.targetUserName: "{_escape_query_term(user)}")'
        )
    if isinstance(iocs, Mapping):
        for domain in list(iocs.get("domain") or [])[:2]:
            clauses.append(f'full_log: "*{_escape_query_term(domain)}*"')
        for fhash in list(iocs.get("hash") or [])[:2]:
            clauses.append(f'full_log: "*{_escape_query_term(fhash)}*"')

    if not clauses:
        desc = str(record.get("rule_description") or "").strip()[:60]
        return f'rule.description: "*{_escape_query_term(desc)}*"' if desc else "*"
    return " OR ".join(clauses)


def _infer_logsource(record: Mapping[str, Any]) -> tuple[str, str]:
    text = " ".join(
        [
            str(record.get("rule_description") or ""),
            str(record.get("full_log") or ""),
        ]
    ).lower()
    if "sysmon" in text or "powershell" in text or "lsass" in text or "schtasks" in text:
        return "process_creation", "windows"
    if "winevtlog" in text or "eventid" in text or "rdp" in text:
        return "security", "windows"
    if "sshd" in text or "sudo" in text or "iptables" in text:
        return "syslog", "linux"
    if "http/" in text or "sqlmap" in text or "get /" in text:
        return "webserver", "linux"
    return "siem", "any"


def generate_sigma_lite_rule(record: Mapping[str, Any]) -> str:
    """Generate a lightweight Sigma-style YAML detection rule draft from a triaged alert.

    Intended as a starting template for detection engineers — review and tune
    before deploying to any SIEM.
    """
    alert_id = str(record.get("alert_id") or "custom").strip()
    title = str(record.get("rule_description") or f"SOC Alert {alert_id}").strip().replace('"', "'")
    severity = str(record.get("severity") or "medium").strip().lower()
    if severity not in {"low", "medium", "high", "critical"}:
        severity = "medium"

    category, product = _infer_logsource(record)
    techniques = [str(t).strip().lower() for t in (record.get("techniques") or []) if str(t).strip()]
    tags = [f"attack.{t}" for t in techniques] or ["attack.unknown"]

    iocs = record.get("iocs") or {}
    selection_lines: list[str] = []
    rule_id = str(record.get("rule_id") or "").strip()
    if rule_id:
        selection_lines.append(f'    rule.id: "{_escape_query_term(rule_id)}"')
    src_ip = str(record.get("src_ip") or "").strip()
    if src_ip:
        selection_lines.append(f'    data.srcip: "{_escape_query_term(src_ip)}"')
    if isinstance(iocs, Mapping):
        domains = list(iocs.get("domain") or [])[:3]
        hashes = list(iocs.get("hash") or [])[:3]
        if domains:
            selection_lines.append("    full_log|contains:")
            for dom in domains:
                selection_lines.append(f'      - "{_escape_query_term(dom)}"')
        if hashes:
            selection_lines.append("    hashes|contains:")
            for h in hashes:
                selection_lines.append(f'      - "{_escape_query_term(h)}"')
    if not selection_lines:
        keyword = str(record.get("rule_description") or "suspicious").split()[:3]
        selection_lines.append(f'    full_log|contains: "{_escape_query_term(" ".join(keyword))}"')

    tags_block = "\n".join(f"  - {tag}" for tag in tags)
    sel_block = "\n".join(selection_lines)
    return (
        f'title: "Draft: {title}"\n'
        f"id: soc-workbench-{alert_id}\n"
        f"status: experimental\n"
        f"description: Auto-generated hunt template from local triage (human review required).\n"
        f"logsource:\n"
        f"  category: {category}\n"
        f"  product: {product}\n"
        f"detection:\n"
        f"  selection:\n"
        f"{sel_block}\n"
        f"  condition: selection\n"
        f"level: {severity}\n"
        f"tags:\n"
        f"{tags_block}\n"
    )
