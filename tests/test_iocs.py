"""Unit tests for regex IOC extraction and local watchlist matching."""

from __future__ import annotations

from analysis.iocs import extract_iocs, match_watchlist
from ingestion.parser import parse_alert


def test_extract_iocs_from_windows_and_network_logs() -> None:
    sha256 = "a" * 64
    md5 = "d41d8cd98f00b204e9800998ecf8427e"
    alert = parse_alert(
        {
            "id": "ioc-1",
            "rule": {"id": "91802", "level": 12, "description": "Malicious beacon to evil-c2.example"},
            "agent": {"name": "win-ws-014"},
            "data": {"srcip": "185.220.101.45", "dstuser": "j.miller"},
            "full_log": (
                f"Process C:\\Users\\j.miller\\AppData\\Roaming\\dropper.exe contacted "
                f"evil-c2.example (185.220.101.45) downloading /tmp/payload.sh "
                f"sha256={sha256} md5={md5} powershell.exe"
            ),
        }
    )

    iocs = extract_iocs(alert)
    assert "185.220.101.45" in iocs["ip"]
    assert "evil-c2.example" in iocs["domain"]
    assert "powershell.exe" not in iocs["domain"]
    assert "dropper.exe" not in iocs["domain"]
    assert sha256 in iocs["hash"]
    assert md5 in iocs["hash"]
    assert "j.miller" in iocs["username"]
    assert any("dropper.exe" in p for p in iocs["filepath"])
    assert "/tmp/payload.sh" in iocs["filepath"]


def test_match_watchlist_case_insensitive_and_deduped() -> None:
    iocs = {
        "ip": ["185.220.101.45", "10.10.1.5"],
        "domain": ["evil-c2.example"],
        "hash": [],
        "username": ["j.miller"],
        "filepath": [],
    }
    watchlist = [
        {"ioc_type": "ip", "value": "185.220.101.45", "label": "Known Tor Exit", "reason": "Repeated SSH attacks"},
        {"ioc_type": "domain", "value": "EVIL-C2.EXAMPLE", "label": "C2 Domain", "reason": "Internal blocklist"},
        {"ioc_type": "ip", "value": "1.2.3.4", "label": "Unused", "reason": ""},
    ]
    hits = match_watchlist(iocs, watchlist)
    assert len(hits) == 2
    hit_keys = {(h["ioc_type"], h["value"].lower()) for h in hits}
    assert hit_keys == {("ip", "185.220.101.45"), ("domain", "evil-c2.example")}
