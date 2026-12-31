"""Regex-based IOC extractor and local watchlist matcher (100% offline)."""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Iterable, Mapping

from ingestion.parser import NormalizedAlert

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_HASH_SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
_HASH_SHA1_RE = re.compile(r"\b[a-fA-F0-9]{40}\b")
_HASH_MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")
_DOMAIN_RE = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,15}\b"
)
_WIN_PATH_RE = re.compile(r"[A-Za-z]:\\(?:[^\s'\",;<>|*?]+)")
_LINUX_PATH_RE = re.compile(
    r"(?:(?<=^)|(?<=[\s'\"=(,:]))/(?:usr|var|etc|tmp|srv|home|opt|root|bin|sbin|proc|mnt|var/log)(?:/[A-Za-z0-9._-]+)+"
)
_USER_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?:user(?:name)?|dstuser|srcuser)\s*[=:]\s*['\"]?([A-Za-z0-9._-]{2,40})['\"]?", re.IGNORECASE),
    re.compile(r"(?:Accepted|Failed)\s+(?:password|publickey)\s+for\s+(?:invalid\s+user\s+)?([A-Za-z0-9._-]{2,40})\s+from\b", re.IGNORECASE),
    re.compile(r"\bAccount\s+'([A-Za-z0-9._-]{2,40})'\s+failed\b", re.IGNORECASE),
    re.compile(r"\bby\s+([A-Za-z0-9._-]{2,40})\b", re.IGNORECASE),
)

# File extensions commonly mistaken for domains inside Windows/Linux logs
_IGNORED_DOMAIN_TLDS = {
    "exe", "dll", "sys", "ps1", "bat", "cmd", "vbs", "js", "jar", "py", "sh",
    "php", "asp", "aspx", "jsp", "html", "htm", "json", "xml", "csv", "txt",
    "log", "bak", "tmp", "locked", "enc", "zip", "tar", "gz", "rar", "7z",
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "lnk", "msi", "iso",
    "cfg", "conf", "ini", "yaml", "yml", "db", "sqlite",
}
_IGNORED_USER_TOKENS = {
    "the", "a", "an", "invalid", "unknown", "none", "null", "n/a", "system",
    "password", "executing", "running", "opening", "user", "account",
}


def _dedupe(items: Iterable[str], lower: bool = False) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for raw in items:
        text = str(raw).strip().rstrip(".,;:)'\"")
        if not text:
            continue
        key = text.lower() if lower else text
        if key not in seen:
            seen.add(key)
            result.append(text.lower() if lower else text)
    return result


def _is_valid_ipv4(candidate: str) -> bool:
    try:
        ipaddress.IPv4Address(candidate)
        return True
    except ValueError:
        return False


def _extract_domains(text: str) -> list[str]:
    domains: list[str] = []
    for match in _DOMAIN_RE.findall(text):
        lower = match.lower()
        tld = lower.rsplit(".", 1)[-1]
        if tld in _IGNORED_DOMAIN_TLDS:
            continue
        if lower.startswith(("0.", "1.", "2.")) or _is_valid_ipv4(lower):
            continue
        domains.append(lower)
    return _dedupe(domains, lower=True)


def _extract_hashes(text: str) -> list[str]:
    sha256 = _HASH_SHA256_RE.findall(text)
    remaining = _HASH_SHA256_RE.sub(" ", text)
    sha1 = _HASH_SHA1_RE.findall(remaining)
    remaining = _HASH_SHA1_RE.sub(" ", remaining)
    md5 = _HASH_MD5_RE.findall(remaining)
    return _dedupe(sha256 + sha1 + md5, lower=True)


def _extract_filepaths(text: str) -> list[str]:
    win_paths = [p.rstrip(".,;:)'\"") for p in _WIN_PATH_RE.findall(text)]
    linux_paths = [p.rstrip(".,;:)'\"") for p in _LINUX_PATH_RE.findall(text)]
    return _dedupe(win_paths + linux_paths, lower=False)


def _extract_usernames(alert: NormalizedAlert, text: str) -> list[str]:
    candidates: list[str] = []
    if alert.user:
        candidates.append(alert.user)
    for pattern in _USER_PATTERNS:
        for match in pattern.findall(text):
            token = match.strip()
            if token and token.lower() not in _IGNORED_USER_TOKENS and not token.isdigit():
                candidates.append(token)
    return _dedupe(candidates, lower=False)


def extract_iocs(alert: NormalizedAlert) -> dict[str, list[str]]:
    """Extract IOCs locally from a normalized alert using regular expressions.

    Returns a dictionary keyed by ``ip``, ``domain``, ``hash``, ``username``,
    and ``filepath``.
    """
    chunks = [alert.src_ip, alert.user, alert.rule_description, alert.full_log]
    raw_data = alert.raw_alert.get("data") if isinstance(alert.raw_alert, dict) else None
    if isinstance(raw_data, dict):
        for key in ("dstip", "dst_ip", "url", "domain", "hash", "md5", "sha1", "sha256"):
            val = raw_data.get(key)
            if isinstance(val, str) and val.strip():
                chunks.append(val)
        win_ed = (raw_data.get("win") or {}).get("eventdata") if isinstance(raw_data.get("win"), dict) else None
        if isinstance(win_ed, dict):
            for key in ("image", "parentImage", "targetImage", "commandLine", "targetUserName", "subjectUserName", "ipAddress", "hashes"):
                val = win_ed.get(key)
                if isinstance(val, str) and val.strip():
                    chunks.append(val)

    combined = "\n".join(c for c in chunks if c)
    ips = _dedupe(ip for ip in _IPV4_RE.findall(combined) if _is_valid_ipv4(ip))
    domains = _extract_domains(combined)
    hashes = _extract_hashes(combined)
    filepaths = _extract_filepaths(combined)
    usernames = _extract_usernames(alert, combined)

    return {
        "ip": ips,
        "domain": domains,
        "hash": hashes,
        "username": usernames,
        "filepath": filepaths,
    }


def match_watchlist(
    iocs: Mapping[str, Iterable[str]],
    watchlist_entries: Iterable[Mapping[str, Any]],
) -> list[dict[str, str]]:
    """Match extracted IOCs against local watchlist entries (case-insensitive).

    Args:
        iocs: Dict produced by ``extract_iocs()``.
        watchlist_entries: Iterable of dicts containing ``ioc_type``, ``value``,
            and optional ``label`` / ``reason`` fields.

    Returns:
        Deduplicated list of match dicts describing each hit.
    """
    lookup: dict[tuple[str, str], Mapping[str, Any]] = {}
    for entry in watchlist_entries:
        etype = str(entry.get("ioc_type") or "").strip().lower()
        eval_str = str(entry.get("value") or "").strip().lower()
        if etype and eval_str:
            lookup[(etype, eval_str)] = entry

    if not lookup:
        return []

    hits: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for ioc_type, values in iocs.items():
        norm_type = str(ioc_type).strip().lower()
        for value in values:
            norm_val = str(value).strip().lower()
            key = (norm_type, norm_val)
            if key in lookup and key not in seen:
                seen.add(key)
                entry = lookup[key]
                hits.append(
                    {
                        "ioc_type": norm_type,
                        "value": str(value),
                        "label": str(entry.get("label") or "Watchlisted"),
                        "reason": str(entry.get("reason") or ""),
                    }
                )
    return hits
