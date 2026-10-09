"""MITRE ATT&CK technique mapping from observed artifacts.

Every technique maps to evidence the core engine or this package already
produced - nothing is guessed. Used by the report builder for the
"DESTRUCTIVE BEHAVIOR / ATT&CK" section.
"""

from __future__ import annotations

# technique id -> (name, ATT&CK tactic, evidence key that fires it)
TECHNIQUES = {
    "T1486": ("Data Encrypted for Impact", "Impact", "encrypted_files"),
    "T1490": ("Inhibit System Recovery", "Impact", "shadow_copy"),
    "T1562.001": ("Impair Defenses: Disable or Modify Tools", "Defense Evasion",
                  "defender_disable"),
    "T1059": ("Command and Scripting Interpreter", "Execution", "shell_commands"),
    "T1059.001": ("PowerShell", "Execution", "powershell"),
    "T1059.003": ("Windows Command Shell", "Execution", "cmd"),
    "T1047": ("Windows Management Instrumentation", "Execution", "wmi"),
    "T1569.002": ("Service Execution", "Execution", "services"),
    "T1548.002": ("Bypass User Account Control", "Privilege Escalation", "uac_bypass"),
    "T1078": ("Valid Accounts", "Persistence", "credential_access"),
    "T1003": ("OS Credential Dumping", "Credential Access", "credential_dump"),
    "T1003.001": ("LSASS Memory", "Credential Access", "lsass"),
    "T1552.001": ("Credentials In Files", "Credential Access", "credential_files"),
    "T1555.003": ("Credentials from Web Browsers", "Credential Access",
                  "browser_credentials"),
    "T1112": ("Modify Registry", "Defense Evasion", "registry_mod"),
    "T1489": ("Service Stop", "Impact", "service_stop"),
    "T1485": ("Data Destruction", "Impact", "data_destruction"),
    "T1560.001": ("Archive via Utility", "Collection", "archive_tools"),
    "T1041": ("Exfiltration Over C2 Channel", "Exfiltration", "exfiltration"),
    "T1027": ("Obfuscated Files or Information", "Defense Evasion", "packed"),
    "T1027.002": ("Software Packing", "Defense Evasion", "packed"),
    "T1219": ("Remote Access Software", "Command and Control", "remote_access"),
    "T1105": ("Ingress Tool Transfer", "Command and Control", "tool_transfer"),
    "T1570": ("Lateral Tool Transfer", "Lateral Movement", "tool_transfer"),
    "T1021": ("Remote Services", "Lateral Movement", "remote_services"),
    "T1080": ("Taint Shared Content", "Lateral Movement", "share_enumeration"),
    "T1135": ("Network Share Discovery", "Discovery", "share_enumeration"),
    "T1016": ("System Network Configuration Discovery", "Discovery",
              "network_config"),
    "T1110": ("Brute Force", "Credential Access", "brute_force"),
    "T1550.002": ("Pass the Hash", "Credential Access", "pass_the_hash"),
}

# evidence key -> supporting signal description
EVIDENCE_LABELS = {
    "encrypted_files": "encrypted/renamed files detected (extension pattern, entropy)",
    "shadow_copy": "shadow-copy/backup deletion commands (vssadmin, wbadmin, bcdedit)",
    "defender_disable": "Defender/AV disable attempts (Set-MpPreference, sc stop)",
    "shell_commands": "cmd/PowerShell command lines recovered from strings",
    "powershell": "PowerShell invocation strings",
    "cmd": "cmd.exe invocation strings",
    "wmi": "WMI usage (wmic, Get-WmiObject, Win32_... classes)",
    "services": "service installation/manipulation strings (sc.exe create/start)",
    "uac_bypass": "UAC bypass artifacts",
    "credential_access": "credential access indicators",
    "credential_dump": "credential dumping tooling/strings",
    "lsass": "LSASS access indicators",
    "credential_files": "credential files referenced (config, .kdbx, unattend)",
    "browser_credentials": "browser credential store paths",
    "registry_mod": "registry modification commands",
    "service_stop": "service stop commands (net stop, sc stop, taskkill)",
    "data_destruction": "data destruction commands (cipher /w, del /s)",
    "archive_tools": "archive utility usage (7z, tar, rar, makecab)",
    "exfiltration": "exfiltration/upload indicators (mega, sender, curl upload)",
    "packed": "PE is packed/obfuscated (entropy + entry-point section)",
    "remote_access": "remote access tooling (AnyDesk, TeamViewer, screenconnect)",
    "tool_transfer": "tool download/transfer (certutil, bitsadmin, curl, wget)",
    "remote_services": "remote service protocols (RDP, SMB, winrm, ssh)",
    "share_enumeration": "network share enumeration",
    "network_config": "network configuration discovery",
    "brute_force": "brute-force patterns",
    "pass_the_hash": "pass-the-hash indicators (sekurlsa, mimikatz)",
}


def map_techniques(hits: dict, family: dict = None) -> list:
    """hits: evidence key -> bool/int (truthy = observed).
    Returns sorted technique dicts."""
    out = []
    for tid, (name, tactic, key) in TECHNIQUES.items():
        if hits.get(key):
            out.append({
                "technique": tid,
                "name": name,
                "tactic": tactic,
                "evidence": EVIDENCE_LABELS.get(key, key),
                "confidence": "high" if hits.get(key) is True else "medium",
            })
    out.sort(key=lambda t: (t["tactic"], t["technique"]))
    return out
