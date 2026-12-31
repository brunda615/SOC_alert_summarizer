"""Generate >=100 realistic synthetic Wazuh-style JSON alerts and ground-truth labels."""

from __future__ import annotations

import argparse
import csv
import json
import random
import zlib
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import config

_HOSTS_LINUX = ["web-prod-01", "api-gw-02", "db-prod-01", "auth-srv-01", "app-node-04"]
_HOSTS_WINDOWS = ["win-ws-014", "win-ws-027", "dc-01", "fin-laptop-08", "rdp-jump-01"]
_EXT_IPS = [
    "185.220.101.45",
    "45.155.205.91",
    "91.240.118.172",
    "103.149.28.19",
    "194.26.135.84",
    "178.128.94.201",
]
_INT_SCANNER_IPS = ["10.20.99.10", "10.20.99.11"]
_ADMIN_USERS = ["j.miller", "k.patel", "s.rodriguez", "d.chen", "a.okafor"]
_TARGET_USERS = ["root", "admin", "ubuntu", "deploy", "svc_sql", "j.miller", "Administrator"]


def _iso_ts(base: datetime, offset_minutes: int, offset_seconds: int = 0) -> str:
    dt = base + timedelta(minutes=offset_minutes, seconds=offset_seconds)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000+0000")


def _make_alert(
    alert_id: str,
    timestamp: str,
    rule_id: str,
    rule_level: int,
    rule_desc: str,
    groups: list[str],
    host: str,
    agent_ip: str,
    full_log: str,
    data: dict[str, Any] | None = None,
    rule_mitre_ids: list[str] | None = None,
) -> dict[str, Any]:
    rule_block: dict[str, Any] = {
        "id": rule_id,
        "level": rule_level,
        "description": rule_desc,
        "groups": groups,
    }
    if rule_mitre_ids:
        rule_block["mitre"] = {"id": rule_mitre_ids}

    alert: dict[str, Any] = {
        "timestamp": timestamp,
        "id": alert_id,
        "rule": rule_block,
        "agent": {"id": f"{zlib.crc32(host.encode('utf-8')) % 900 + 100:03d}", "name": host, "ip": agent_ip},
        "manager": {"name": "wazuh-mgr-01"},
        "full_log": full_log,
    }
    if data:
        alert["data"] = data
    return alert


def generate_dataset(
    count: int = 120,
    seed: int = 42,
    alerts_path: Path = config.ALERTS_PATH,
    labels_path: Path = config.LABELS_PATH,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Generate synthetic Wazuh alerts and matching ground-truth CSV labels.

    Covers 15 scenarios (12 attack behaviors + 3 benign false-positive classes)
    with correlated timestamps for incident grouping demos.
    """
    if count < 100:
        raise ValueError("Dataset count must be at least 100 alerts.")

    rng = random.Random(seed)
    base_time = datetime(2026, 11, 29, 8, 0, 0, tzinfo=timezone.utc)

    # Define scenario templates (attack + benign)
    scenarios = [
        "ssh_brute_force",
        "rdp_brute_force",
        "brute_force_then_success",
        "office_encoded_powershell",
        "lsass_credential_dump",
        "new_admin_account",
        "scheduled_task_persistence",
        "port_scan",
        "web_sqli",
        "data_exfiltration",
        "ransomware_encryption",
        "log_clearing",
        "benign_admin_typo",
        "benign_vuln_scanner",
        "benign_backup_job",
    ]

    alerts: list[dict[str, Any]] = []
    labels: list[dict[str, Any]] = []

    for idx in range(count):
        scenario = scenarios[idx % len(scenarios)]
        alert_id = f"wazuh-{idx + 1:04d}"
        # Keep clusters close in time every ~15 alerts so incident grouping finds multi-alert chains
        cluster_offset = (idx // 6) * 45 + (idx % 6) * 3
        ts = _iso_ts(base_time, offset_minutes=cluster_offset, offset_seconds=rng.randint(0, 50))
        include_rule_hint = (idx % 4 == 0)  # Only 25% carry rule-provided MITRE hints

        linux_host = _HOSTS_LINUX[idx % len(_HOSTS_LINUX)]
        win_host = _HOSTS_WINDOWS[idx % len(_HOSTS_WINDOWS)]
        ext_ip = _EXT_IPS[idx % len(_EXT_IPS)]
        user = _TARGET_USERS[idx % len(_TARGET_USERS)]
        admin_user = _ADMIN_USERS[idx % len(_ADMIN_USERS)]
        agent_ip = f"10.10.{(idx % 4) + 1}.{20 + (idx % 40)}"

        if scenario == "ssh_brute_force":
            port = rng.randint(41000, 62000)
            attempts = rng.randint(12, 48)
            raw = _make_alert(
                alert_id=alert_id,
                timestamp=ts,
                rule_id="5763",
                rule_level=10,
                rule_desc="sshd: brute force trying to get access to the system.",
                groups=["syslog", "sshd", "authentication_failures"],
                host=linux_host,
                agent_ip=agent_ip,
                data={"srcip": ext_ip, "dstuser": user, "srcport": str(port)},
                full_log=(
                    f"sshd[21431]: Failed password for invalid user {user} from {ext_ip} "
                    f"port {port} ssh2 ({attempts} failures in 60s)"
                ),
                rule_mitre_ids=["T1110.001"] if include_rule_hint else None,
            )
            gt_techs = ["T1110.001"]
            gt_fp = False
            gt_sev = "Medium"

        elif scenario == "rdp_brute_force":
            attempts = rng.randint(15, 60)
            raw = _make_alert(
                alert_id=alert_id,
                timestamp=ts,
                rule_id="60122",
                rule_level=10,
                rule_desc="Multiple Windows RDP authentication failures from remote host.",
                groups=["windows", "win_authentication_failed"],
                host=win_host,
                agent_ip=agent_ip,
                data={
                    "win": {
                        "system": {"eventID": "4625", "computer": win_host},
                        "eventdata": {
                            "targetUserName": user,
                            "ipAddress": ext_ip,
                            "logonType": "10",
                        },
                    }
                },
                full_log=(
                    f"WinEvtLog: Security: AUDIT_FAILURE(4625): Account '{user}' failed to "
                    f"log on via RemoteInteractive (LogonType 10) from {ext_ip} ({attempts} attempts)."
                ),
                rule_mitre_ids=["T1110.001"] if include_rule_hint else None,
            )
            gt_techs = ["T1110.001"]
            gt_fp = False
            gt_sev = "High"

        elif scenario == "brute_force_then_success":
            raw = _make_alert(
                alert_id=alert_id,
                timestamp=ts,
                rule_id="5760",
                rule_level=12,
                rule_desc="Successful authentication following multiple brute-force failures from same IP.",
                groups=["syslog", "sshd", "authentication_success"],
                host=linux_host,
                agent_ip=agent_ip,
                data={"srcip": ext_ip, "dstuser": user},
                full_log=(
                    f"sshd[28910]: Accepted password for {user} from {ext_ip} port 53214 ssh2 "
                    f"immediately after 24 failed login attempts from {ext_ip}."
                ),
                rule_mitre_ids=["T1110", "T1078"] if include_rule_hint else None,
            )
            gt_techs = ["T1110.001", "T1078"]
            gt_fp = False
            gt_sev = "Critical"

        elif scenario == "office_encoded_powershell":
            parent = rng.choice(["WINWORD.EXE", "EXCEL.EXE", "OUTLOOK.EXE"])
            raw = _make_alert(
                alert_id=alert_id,
                timestamp=ts,
                rule_id="91802",
                rule_level=12,
                rule_desc="Microsoft Office spawned obfuscated encoded PowerShell command.",
                groups=["sysmon", "windows", "powershell"],
                host=win_host,
                agent_ip=agent_ip,
                data={
                    "win": {
                        "eventdata": {
                            "targetUserName": admin_user,
                            "parentImage": f"C:\\Program Files\\Microsoft Office\\root\\Office16\\{parent}",
                            "image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                            "commandLine": "powershell.exe -NoP -W Hidden -EncodedCommand JABjAD0ATgBlAHcALQBPAGIAagBlAGMAdAA...",
                        }
                    }
                },
                full_log=(
                    f"Sysmon EventID 1: Parent={parent}, Process=powershell.exe, User={admin_user}, "
                    "CommandLine='powershell.exe -NoP -W Hidden -EncodedCommand JABjAD0ATgBlAHcALQBPAGIAagBlAGMAdAA...'"
                ),
                rule_mitre_ids=["T1059.001", "T1027"] if include_rule_hint else None,
            )
            gt_techs = ["T1059.001", "T1027"]
            gt_fp = False
            gt_sev = "Critical"

        elif scenario == "lsass_credential_dump":
            tool = rng.choice(["procdump64.exe", "rundll32.exe comsvcs.dll,MiniDump", "mimikatz.exe"])
            raw = _make_alert(
                alert_id=alert_id,
                timestamp=ts,
                rule_id="92210",
                rule_level=14,
                rule_desc="Process accessed LSASS memory to dump credentials.",
                groups=["sysmon", "windows", "credential_access"],
                host=win_host,
                agent_ip=agent_ip,
                data={
                    "win": {
                        "eventdata": {
                            "targetUserName": admin_user,
                            "grantedAccess": "0x1010",
                            "targetImage": "C:\\Windows\\System32\\lsass.exe",
                        }
                    }
                },
                full_log=(
                    f"Sysmon EventID 10: Process {tool} opened handle to lsass.exe with "
                    f"GrantedAccess=0x1010 under user {admin_user} on {win_host}."
                ),
                rule_mitre_ids=["T1003.001"] if include_rule_hint else None,
            )
            gt_techs = ["T1003.001"]
            gt_fp = False
            gt_sev = "Critical"

        elif scenario == "new_admin_account":
            new_acct = f"svc_support_{idx % 10}"
            raw = _make_alert(
                alert_id=alert_id,
                timestamp=ts,
                rule_id="60109",
                rule_level=11,
                rule_desc="New local user account created and added to Administrators group.",
                groups=["windows", "account_changed"],
                host=win_host,
                agent_ip=agent_ip,
                data={"dstuser": new_acct, "srcuser": admin_user},
                full_log=(
                    f"WinEvtLog: Security(4720/4732): User {admin_user} created account '{new_acct}' "
                    f"and added it to local group 'Administrators' on {win_host}."
                ),
                rule_mitre_ids=["T1136.001", "T1098"] if include_rule_hint else None,
            )
            gt_techs = ["T1136.001", "T1098"]
            gt_fp = False
            gt_sev = "High"

        elif scenario == "scheduled_task_persistence":
            task_name = f"\\Microsoft\\Windows\\SyncUpdater{idx % 7}"
            raw = _make_alert(
                alert_id=alert_id,
                timestamp=ts,
                rule_id="92150",
                rule_level=10,
                rule_desc="Suspicious scheduled task registered executing binary from AppData.",
                groups=["sysmon", "windows", "persistence"],
                host=win_host,
                agent_ip=agent_ip,
                data={"dstuser": admin_user},
                full_log=(
                    f"Security EventID 4698 / schtasks.exe: Created scheduled task '{task_name}' "
                    f"running 'C:\\Users\\{admin_user}\\AppData\\Roaming\\updater.exe' at logon."
                ),
                rule_mitre_ids=["T1053.005"] if include_rule_hint else None,
            )
            gt_techs = ["T1053.005"]
            gt_fp = False
            gt_sev = "High"

        elif scenario == "port_scan":
            raw = _make_alert(
                alert_id=alert_id,
                timestamp=ts,
                rule_id="40501",
                rule_level=7,
                rule_desc="Firewall detected rapid TCP SYN port scan across multiple destination ports.",
                groups=["firewall", "recon"],
                host=linux_host,
                agent_ip=agent_ip,
                data={"srcip": ext_ip},
                full_log=(
                    f"kernel: iptables-drop: SRC={ext_ip} DST={agent_ip} PROTO=TCP SYN scan "
                    "hitting 142 distinct ports (22, 80, 443, 445, 3389, 8080...) within 15s."
                ),
                rule_mitre_ids=["T1046"] if include_rule_hint else None,
            )
            gt_techs = ["T1046"]
            gt_fp = False
            gt_sev = "Medium"

        elif scenario == "web_sqli":
            payload = rng.choice(
                [
                    "/login.php?user=admin'+OR+1=1--",
                    "/api/items?id=4+UNION+SELECT+username,password+FROM+users--",
                    "/search?q=';WAITFOR+DELAY+'0:0:5'--",
                ]
            )
            raw = _make_alert(
                alert_id=alert_id,
                timestamp=ts,
                rule_id="31103",
                rule_level=11,
                rule_desc="Web server SQL injection attempt detected in HTTP request URI.",
                groups=["web", "attack", "sqli"],
                host=linux_host,
                agent_ip=agent_ip,
                data={"srcip": ext_ip, "url": payload},
                full_log=(
                    f'{ext_ip} - - "GET {payload} HTTP/1.1" 500 1842 "-" "sqlmap/1.8"'
                ),
                rule_mitre_ids=["T1190"] if include_rule_hint else None,
            )
            gt_techs = ["T1190"]
            gt_fp = False
            gt_sev = "High"

        elif scenario == "data_exfiltration":
            mb = rng.randint(450, 2400)
            raw = _make_alert(
                alert_id=alert_id,
                timestamp=ts,
                rule_id="87910",
                rule_level=12,
                rule_desc="Anomalous large outbound archive transfer to untrusted external IP.",
                groups=["network", "exfiltration", "dlp"],
                host=linux_host,
                agent_ip=agent_ip,
                data={"srcip": agent_ip, "dstip": ext_ip, "dstuser": user},
                full_log=(
                    f"suricata: Outbound HTTPS/TLS transfer of {mb} MB from {linux_host} ({agent_ip}) "
                    f"to external IP {ext_ip}:443 after archiving /srv/finance/exports.tar.gz."
                ),
                rule_mitre_ids=["T1041"] if include_rule_hint else None,
            )
            gt_techs = ["T1041"]
            gt_fp = False
            gt_sev = "Critical"

        elif scenario == "ransomware_encryption":
            raw = _make_alert(
                alert_id=alert_id,
                timestamp=ts,
                rule_id="92400",
                rule_level=15,
                rule_desc="Rapid mass file renaming with .locked extension and shadow copy deletion.",
                groups=["sysmon", "ransomware", "syscheck"],
                host=win_host,
                agent_ip=agent_ip,
                data={"dstuser": admin_user},
                full_log=(
                    f"vssadmin.exe delete shadows /all /quiet executed on {win_host} by {admin_user}; "
                    "1,840 files renamed to *.locked in C:\\Shares\\Finance within 20s."
                ),
                rule_mitre_ids=["T1486", "T1490"] if include_rule_hint else None,
            )
            gt_techs = ["T1486", "T1490"]
            gt_fp = False
            gt_sev = "Critical"

        elif scenario == "log_clearing":
            raw = _make_alert(
                alert_id=alert_id,
                timestamp=ts,
                rule_id="60115",
                rule_level=12,
                rule_desc="Windows Security Event Log cleared via wevtutil.",
                groups=["windows", "defense_evasion"],
                host=win_host,
                agent_ip=agent_ip,
                data={"dstuser": admin_user},
                full_log=(
                    f"WinEvtLog: Security(1102): The audit log was cleared on {win_host} "
                    f"by {admin_user} executing 'wevtutil cl Security' (indicator removal)."
                ),
                rule_mitre_ids=["T1070"] if include_rule_hint else None,
            )
            gt_techs = ["T1070"]
            gt_fp = False
            gt_sev = "High"

        elif scenario == "benign_admin_typo":
            raw = _make_alert(
                alert_id=alert_id,
                timestamp=ts,
                rule_id="5503",
                rule_level=5,
                rule_desc="User mistyped sudo/SSH password twice from internal corporate VPN.",
                groups=["syslog", "pam", "authentication_failed"],
                host=linux_host,
                agent_ip=agent_ip,
                data={"srcip": f"10.8.0.{20 + (idx % 30)}", "dstuser": admin_user},
                full_log=(
                    f"sudo: pam_unix(sudo:auth): authentication failure; user={admin_user} "
                    f"from corporate VPN 10.8.0.{20 + (idx % 30)}, followed immediately by successful sudo."
                ),
                rule_mitre_ids=None,
            )
            gt_techs = []
            gt_fp = True
            gt_sev = "Low"

        elif scenario == "benign_vuln_scanner":
            scanner_ip = _INT_SCANNER_IPS[idx % len(_INT_SCANNER_IPS)]
            raw = _make_alert(
                alert_id=alert_id,
                timestamp=ts,
                rule_id="31151",
                rule_level=8,
                rule_desc="Multiple HTTP 404/probe requests from authorized Nessus vulnerability scanner.",
                groups=["web", "scan"],
                host=linux_host,
                agent_ip=agent_ip,
                data={"srcip": scanner_ip, "url": "/cgi-bin/test-cgi"},
                full_log=(
                    f'{scanner_ip} - - "GET /cgi-bin/test-cgi HTTP/1.1" 404 312 "-" '
                    '"Nessus SOAP Scanner (Authorized Weekly Scan Window)"'
                ),
                rule_mitre_ids=None,
            )
            gt_techs = []
            gt_fp = True
            gt_sev = "Low"

        else:  # benign_backup_job
            raw = _make_alert(
                alert_id=alert_id,
                timestamp=ts,
                rule_id="87901",
                rule_level=7,
                rule_desc="Scheduled nightly backup archive transferred to internal backup repository.",
                groups=["system", "backup"],
                host=linux_host,
                agent_ip=agent_ip,
                data={"srcip": agent_ip, "dstip": "10.10.250.10", "dstuser": "svc_backup"},
                full_log=(
                    f"cron[4120]: (svc_backup) CMD (/usr/local/bin/nightly_restic_backup.sh): "
                    f"transferred 1.8 GB snapshot from {linux_host} to internal backup NAS 10.10.250.10."
                ),
                rule_mitre_ids=None,
            )
            gt_techs = []
            gt_fp = True
            gt_sev = "Low"

        alerts.append(raw)
        labels.append(
            {
                "alert_id": alert_id,
                "scenario": scenario,
                "ground_truth_techniques": ";".join(gt_techs),
                "is_false_positive": str(gt_fp).lower(),
                "ground_truth_severity": gt_sev,
            }
        )

    alerts_path = Path(alerts_path)
    alerts_path.parent.mkdir(parents=True, exist_ok=True)
    with alerts_path.open("w", encoding="utf-8") as handle:
        for alert in alerts:
            handle.write(json.dumps(alert) + "\n")

    labels_path = Path(labels_path)
    labels_path.parent.mkdir(parents=True, exist_ok=True)
    with labels_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=[
                "alert_id",
                "scenario",
                "ground_truth_techniques",
                "is_false_positive",
                "ground_truth_severity",
            ],
        )
        writer.writeheader()
        writer.writerows(labels)

    return alerts, labels


def main() -> None:
    """CLI entry point for generating synthetic Wazuh alerts and ground-truth labels."""
    parser = argparse.ArgumentParser(description="Generate synthetic Wazuh alert dataset.")
    parser.add_argument("--count", type=int, default=120, help="Number of alerts (>=100).")
    parser.add_argument("--seed", type=int, default=42, help="Random seed.")
    args = parser.parse_args()

    alerts, labels = generate_dataset(count=args.count, seed=args.seed)
    print(f"Generated {len(alerts)} alerts -> {config.ALERTS_PATH}")
    print(f"Generated {len(labels)} ground-truth labels -> {config.LABELS_PATH}")


if __name__ == "__main__":
    main()
