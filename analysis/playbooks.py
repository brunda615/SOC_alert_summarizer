"""MITRE-mapped Tier-1 SOC investigation playbooks (advisory only)."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Iterable, Sequence


@dataclass(slots=True)
class ResponsePlaybook:
    """Structured Tier-1 response runbook linked to MITRE techniques or tactics.

    All actions and commands are read-only investigation or advisory containment
    guidance; the application never executes them automatically.
    """

    playbook_id: str
    title: str
    trigger_techniques: tuple[str, ...]
    trigger_tactics: tuple[str, ...]
    containment_advice: list[str]
    evidence_to_collect: list[str]
    escalation_criteria: list[str]
    recovery_checks: list[str]
    readonly_commands: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize playbook to a dictionary."""
        return asdict(self)


_PLAYBOOKS: tuple[ResponsePlaybook, ...] = (
    ResponsePlaybook(
        playbook_id="PB-001",
        title="Brute-Force & Compromised Account Investigation",
        trigger_techniques=("T1110", "T1110.001", "T1110.003", "T1078"),
        trigger_tactics=("credential-access", "initial-access"),
        containment_advice=[
            "Review whether the source IP is internal/authorized before requesting a firewall block.",
            "If a successful login followed failures, advise resetting the target account password and revoking active sessions/MFA tokens.",
            "Confirm whether the user was connected via approved VPN or expected travel window.",
        ],
        evidence_to_collect=[
            "Full SSH auth.log / Windows Security Event IDs 4625 (fail) and 4624 (success, LogonType 3/10).",
            "Source IP geolocation/internal asset ownership and list of all targeted usernames.",
            "Commands or processes started within 30 minutes of any successful login.",
        ],
        escalation_criteria=[
            "Any successful login after multiple failures from an external or watchlisted IP.",
            "Privileged account (root, Administrator, domain admin, svc_*) targeted successfully.",
            "Same source IP attacking 3 or more hosts within the correlation window.",
        ],
        recovery_checks=[
            "Verify MFA is enforced and legacy auth/password login is disabled where feasible.",
            "Confirm no unauthorized SSH keys, new accounts, or scheduled tasks were added post-login.",
        ],
        readonly_commands=[
            "# Linux (read-only): recent failed/accepted SSH logins",
            "grep -E 'Failed password|Accepted password' /var/log/auth.log | tail -n 30",
            "# Windows PowerShell (read-only): last 20 RDP failed logons",
            "Get-WinEvent -FilterHashtable @{LogName='Security';Id=4625} -MaxEvents 20 | Format-Table TimeCreated,Message -Wrap",
        ],
    ),
    ResponsePlaybook(
        playbook_id="PB-002",
        title="Suspicious PowerShell / Obfuscated Script Execution",
        trigger_techniques=("T1059", "T1059.001", "T1027", "T1204"),
        trigger_tactics=("execution",),
        containment_advice=[
            "Recommend isolating the endpoint from the corporate network if malicious beacon behavior is confirmed.",
            "Preserve volatile memory and script block logs before rebooting or terminating suspicious child processes.",
            "Advise blocking any verified malicious staging domain/IP via change-controlled firewall ticket.",
        ],
        evidence_to_collect=[
            "Sysmon Event ID 1 (Process Create) showing parent process (e.g., WINWORD.EXE, EXCEL.EXE) and full command line.",
            "Windows PowerShell Operational Event ID 4104 (Script Block Logging).",
            "Hash (SHA-256) and file metadata of any downloaded payload or Office document.",
        ],
        escalation_criteria=[
            "Encoded PowerShell spawned from Microsoft Office, PDF reader, or browser process.",
            "Download cradle (IEX, WebClient, Invoke-WebRequest) or external C2 connection observed.",
            "Script attempts privilege escalation, LSASS access, or security tool disabling.",
        ],
        recovery_checks=[
            "Confirm malicious Office attachment is quarantined from mail gateway for all recipients.",
            "Verify PowerShell Constrained Language Mode and Script Block Logging remain enabled.",
        ],
        readonly_commands=[
            "# Windows PowerShell (read-only): inspect recent Script Block logs",
            "Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-PowerShell/Operational';Id=4104} -MaxEvents 10",
            "# Decode Base64 offline safely (do NOT invoke/execute!):",
            "[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('<ENCODED_STRING>'))",
        ],
    ),
    ResponsePlaybook(
        playbook_id="PB-003",
        title="LSASS Credential Dumping / Memory Access",
        trigger_techniques=("T1003", "T1003.001"),
        trigger_tactics=(),
        containment_advice=[
            "Treat all accounts that recently logged into the affected host as potentially compromised.",
            "Request immediate Tier-2 IR review and advise network containment of the endpoint (especially on Domain Controllers).",
            "Coordinate staged credential rotation (krbtgt double-reset if Domain Controller compromised).",
        ],
        evidence_to_collect=[
            "Sysmon Event ID 10 targeting lsass.exe with GrantedAccess mask (e.g., 0x1010, 0x1410, 0x1FFFFF).",
            "Source process path, command line, signature status, and parent process lineage.",
            "Recent logon sessions on the host and outbound file transfers (e.g., *.dmp archives).",
        ],
        escalation_criteria=[
            "ANY unauthorized process (procdump, comsvcs.dll, mimikatz) opening LSASS handle on a server or DC.",
            "Presence of LSASS dump files on disk or outbound transfer of archive files.",
        ],
        recovery_checks=[
            "Verify Credential Guard / LSA Protection (RunAsPPL) is enabled on Windows endpoints.",
            "Validate no lateral movement followed using compromised user credentials.",
        ],
        readonly_commands=[
            "# Windows PowerShell (read-only): check recent LSASS access Sysmon events",
            "Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational';Id=10} -MaxEvents 20 | Where-Object Message -Match 'lsass.exe'",
        ],
    ),
    ResponsePlaybook(
        playbook_id="PB-004",
        title="Persistence (Scheduled Task / New Admin Account)",
        trigger_techniques=("T1053", "T1053.005", "T1136", "T1136.001", "T1098"),
        trigger_tactics=("persistence", "privilege-escalation"),
        containment_advice=[
            "Cross-check the account or scheduled task creation against approved change-management tickets.",
            "If unauthorized, advise disabling the newly created account and exporting the task XML before deletion.",
            "Identify how the creator account gained access before simply removing persistence.",
        ],
        evidence_to_collect=[
            "Windows Security Event IDs 4698 (Task Created), 4720 (User Created), and 4732 (Member Added to Local Group).",
            "Exact binary path, trigger schedule, and RunAs privilege level (e.g., SYSTEM).",
            "SHA-256 hash and file creation timestamp of the referenced executable.",
        ],
        escalation_criteria=[
            "Task executes binaries from Temp, AppData, or Public folders as SYSTEM.",
            "Unknown account added to Administrators or Domain Admins outside maintenance window.",
        ],
        recovery_checks=[
            "Confirm task/account is removed across all hosts if created via script or GPO.",
            "Audit all privileged group memberships after remediation.",
        ],
        readonly_commands=[
            "# Windows PowerShell (read-only): export suspicious task definition",
            "Get-ScheduledTask -TaskName '<TASK_NAME>' | Export-ScheduledTask",
            "# Check recent local admin additions (Event 4732)",
            "Get-WinEvent -FilterHashtable @{LogName='Security';Id=4732} -MaxEvents 15",
        ],
    ),
    ResponsePlaybook(
        playbook_id="PB-005",
        title="Ransomware / Shadow Copy Deletion / Impact",
        trigger_techniques=("T1486", "T1490"),
        trigger_tactics=("impact",),
        containment_advice=[
            "Immediately escalate to Incident Response Lead and advise isolating the infected host and affected file shares.",
            "Check backup repository health and verify offline/immutable backups remain untouched.",
            "Do NOT power off host unless instructed by IR (preserve volatile evidence if possible).",
        ],
        evidence_to_collect=[
            "Initial execution vector (phishing email, RDP login, vulnerable service) and first renamed file timestamp.",
            "Process tree showing vssadmin, wbadmin, bcdedit, or mass file write/rename bursts.",
            "List of mapped network drives/SMB shares accessed by the user account.",
        ],
        escalation_criteria=[
            "Immediate P1 escalation for any shadow copy deletion combined with mass file renaming.",
        ],
        recovery_checks=[
            "Ensure root cause is eradicated and patient-zero host is rebuilt from clean image before restoring backups.",
            "Test backup integrity on an isolated network segment before production recovery.",
        ],
        readonly_commands=[
            "# Windows (read-only): list recently modified files in suspect folder",
            "Get-ChildItem -Path 'C:\\Shares' -Filter '*.locked' -Recurse -ErrorAction SilentlyContinue | Select-Object -First 25",
        ],
    ),
    ResponsePlaybook(
        playbook_id="PB-006",
        title="Data Exfiltration / Large Outbound Transfer",
        trigger_techniques=("T1041", "T1048"),
        trigger_tactics=("exfiltration",),
        containment_advice=[
            "Confirm whether the destination IP/domain belongs to an approved backup, cloud storage, or partner service.",
            "If unauthorized, request DLP/proxy/firewall review and preserve proxy/NetFlow records.",
        ],
        evidence_to_collect=[
            "Bytes transferred, destination IP/SNI/URL, process owning the outbound socket, and archive filename.",
            "Recent file access/compression commands (tar, zip, 7z, rar) preceding the upload.",
            "User role and whether access to the source directory is expected.",
        ],
        escalation_criteria=[
            "Large (>250 MB) outbound archive transfer to an unapproved external IP or watchlisted host.",
            "Transfer occurs outside business hours involving finance, HR, or source-code repositories.",
        ],
        recovery_checks=[
            "Assess data classification for regulatory/legal notification requirements with IR & legal teams.",
        ],
        readonly_commands=[
            "# Linux (read-only): inspect recent cron backup jobs & archive timestamps",
            "ls -lh /srv/finance/ /tmp/ 2>/dev/null | head -n 30",
        ],
    ),
    ResponsePlaybook(
        playbook_id="PB-007",
        title="Web Application Attack / SQL Injection",
        trigger_techniques=("T1190",),
        trigger_tactics=(),
        containment_advice=[
            "Check HTTP status codes and response byte sizes to distinguish blocked probes from successful extraction.",
            "Confirm whether the source IP is an authorized vulnerability scanner before escalating.",
            "If successful exploitation is suspected, notify the app owner to review WAF rules and DB audit logs.",
        ],
        evidence_to_collect=[
            "Full HTTP request URI, headers, User-Agent, source IP, HTTP status code, and response length.",
            "Database error logs or anomalous SELECT/DUMP queries matching the request timestamp.",
        ],
        escalation_criteria=[
            "HTTP 200 responses with unusually large payloads or DB errors leaking schema details.",
            "Automated scanner (sqlmap) activity from an external non-authorized IP targeting production APIs.",
        ],
        recovery_checks=[
            "Verify parameterized queries/prepared statements are enforced on the affected endpoint.",
        ],
        readonly_commands=[
            "# Linux (read-only): inspect matching requests from suspect IP in nginx access log",
            "grep '<SRC_IP>' /var/log/nginx/access.log | tail -n 30",
        ],
    ),
    ResponsePlaybook(
        playbook_id="PB-008",
        title="Indicator Removal / Security Log Clearing",
        trigger_techniques=("T1070", "T1070.001"),
        trigger_tactics=("defense-evasion",),
        containment_advice=[
            "Treat cleared audit logs as a high-confidence indicator of deliberate evasion or misconfigured maintenance.",
            "Check centralized SIEM/Wazuh manager copies of logs captured prior to clearing.",
        ],
        evidence_to_collect=[
            "Windows Security Event ID 1102 / System Event ID 104 (user who cleared log, timestamp).",
            "Preceding 60 minutes of centrally forwarded Sysmon, authentication, and process logs.",
        ],
        escalation_criteria=[
            "Log clearing outside approved maintenance ticket or performed via wevtutil/Clear-EventLog.",
        ],
        recovery_checks=[
            "Confirm log forwarding to central SIEM stayed active and investigate alerts immediately prior to gap.",
        ],
        readonly_commands=[
            "# Windows PowerShell (read-only): check log-clear events (1102)",
            "Get-WinEvent -FilterHashtable @{LogName='Security';Id=1102} -MaxEvents 10",
        ],
    ),
    ResponsePlaybook(
        playbook_id="PB-009",
        title="Network Reconnaissance / Port Scanning",
        trigger_techniques=("T1046",),
        trigger_tactics=("discovery",),
        containment_advice=[
            "Verify whether the source IP matches an internal authorized scanner (e.g., Nessus/OpenVAS) and scan window.",
            "Review whether any scanned ports accepted connections or generated follow-on auth/exploit alerts.",
        ],
        evidence_to_collect=[
            "Distinct destination ports/hosts probed, SYN/drop counts, and scan duration.",
            "Any follow-up alerts from the same source IP within the next 60 minutes.",
        ],
        escalation_criteria=[
            "Unrecognized external scanner followed by service exploit or brute-force attempts.",
            "Internal host scanning unexpected subnets (possible lateral discovery).",
        ],
        recovery_checks=[
            "Confirm unnecessary management ports (SSH/RDP/SMB) are not exposed publicly.",
        ],
        readonly_commands=[
            "# Linux (read-only): count dropped firewall packets per source IP",
            "grep 'iptables-drop' /var/log/kern.log | tail -n 30",
        ],
    ),
)

_DEFAULT_PLAYBOOK = ResponsePlaybook(
    playbook_id="PB-000",
    title="General Tier-1 Alert Verification Playbook",
    trigger_techniques=(),
    trigger_tactics=(),
    containment_advice=[
        "Gather full context before taking action; confirm asset criticality and user identity.",
        "Escalate to Tier-2 if malicious intent cannot be ruled out with evidence.",
    ],
    evidence_to_collect=[
        "Raw SIEM alert payload, surrounding +/- 15 min logs from the same host/user/IP.",
        "Relevant EDR/Sysmon process tree and network connection metadata.",
    ],
    escalation_criteria=[
        "Repeated high/critical alerts on the same host or privileged account.",
        "Watchlist match or prompt-injection flag on the alert.",
    ],
    recovery_checks=[
        "Document triage findings and final disposition in Case Notes for auditability.",
    ],
    readonly_commands=[],
)


def match_playbooks(
    techniques: Iterable[str] = (),
    tactics: Iterable[str] = (),
    include_fallback: bool = True,
) -> list[ResponsePlaybook]:
    """Return matching Tier-1 investigation playbooks ordered by specificity.

    Technique matches rank ahead of broad tactic matches. Returns the general
    fallback playbook if nothing matches and ``include_fallback=True``.
    """
    norm_techs = {str(t).strip().upper() for t in techniques if str(t).strip()}
    norm_parents = {t.split(".", 1)[0] for t in norm_techs if "." in t}
    all_techs = norm_techs | norm_parents
    norm_tactics = {str(tac).strip().lower() for tac in tactics if str(tac).strip()}

    scored: list[tuple[int, int, ResponsePlaybook]] = []
    for idx, pb in enumerate(_PLAYBOOKS):
        tech_hits = sum(1 for t in pb.trigger_techniques if t.upper() in all_techs)
        tactic_hits = sum(1 for tac in pb.trigger_tactics if tac.lower() in norm_tactics)
        score = tech_hits * 10 + tactic_hits * 2
        if score > 0:
            scored.append((score, -idx, pb))

    scored.sort(key=lambda item: (item[0], item[1]), reverse=True)
    results = [item[2] for item in scored]
    if not results and include_fallback:
        return [_DEFAULT_PLAYBOOK]
    return results


def list_all_playbooks() -> list[ResponsePlaybook]:
    """Return all built-in Tier-1 investigation playbooks."""
    return list(_PLAYBOOKS)
