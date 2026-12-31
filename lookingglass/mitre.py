"""MITRE ATT&CK view: which tactic / technique every Looking Glass rule points at.

A coarse, hand-made mapping (Enterprise matrix): an alert says "this looks like technique X", never "technique X
happened". Rules about health (a disk, a backup, the line) have no technique and are left out of the matrix.
Settings › Custom rules & ATT&CK › *ATT&CK: your own mapping* changes or adds mappings, one per line::

    rule = T1110.003, T1552@credential-access
    rule =                      (nothing after "=": take the rule out of the matrix)

A custom rule (Alerts › Custom rules) carries its own technique in its ATT&CK field.
"""
from __future__ import annotations

import re
from typing import Any

# the Enterprise tactics in kill-chain order: (id, key, label)
TACTICS: list[tuple[str, str, str]] = [
    ("TA0043", "reconnaissance", "Reconnaissance"),
    ("TA0042", "resource-development", "Resource Development"),
    ("TA0001", "initial-access", "Initial Access"),
    ("TA0002", "execution", "Execution"),
    ("TA0003", "persistence", "Persistence"),
    ("TA0004", "privilege-escalation", "Privilege Escalation"),
    ("TA0005", "defense-evasion", "Defense Evasion"),
    ("TA0006", "credential-access", "Credential Access"),
    ("TA0007", "discovery", "Discovery"),
    ("TA0008", "lateral-movement", "Lateral Movement"),
    ("TA0009", "collection", "Collection"),
    ("TA0011", "command-and-control", "Command and Control"),
    ("TA0010", "exfiltration", "Exfiltration"),
    ("TA0040", "impact", "Impact"),
]
TACTIC_KEYS = {key for _, key, _ in TACTICS}

# rule -> [(technique id, technique name, tactic key)]
RULES: dict[str, list[tuple[str, str, str]]] = {
    "port_scan": [("T1595.001", "Active Scanning: Scanning IP Blocks", "reconnaissance"),
                  ("T1046", "Network Service Discovery", "discovery")],
    "host_sweep": [("T1595.001", "Active Scanning: Scanning IP Blocks", "reconnaissance"),
                   ("T1018", "Remote System Discovery", "discovery")],
    "slow_scan": [("T1595", "Active Scanning", "reconnaissance"), ("T1046", "Network Service Discovery", "discovery")],
    "web_scanner": [("T1595.002", "Active Scanning: Vulnerability Scanning", "reconnaissance")],
    "web_attack": [("T1190", "Exploit Public-Facing Application", "initial-access")],
    "honeypot": [("T1595.002", "Active Scanning: Vulnerability Scanning", "reconnaissance")],
    "fail2ban": [("T1110", "Brute Force", "credential-access")],
    "exposed_service": [("T1133", "External Remote Services", "initial-access")],
    "exposure_change": [("T1133", "External Remote Services", "initial-access")],
    "container_vuln": [("T1190", "Exploit Public-Facing Application", "initial-access")],
    "brute_force": [("T1110.001", "Brute Force: Password Guessing", "credential-access")],
    "distributed_brute_force": [("T1110", "Brute Force", "credential-access")],
    "password_spray": [("T1110.003", "Brute Force: Password Spraying", "credential-access")],
    "success_after_failures": [("T1110", "Brute Force", "credential-access"), ("T1078", "Valid Accounts", "initial-access")],
    "login_new_location": [("T1078", "Valid Accounts", "initial-access")],
    "compromised_login": [("T1078", "Valid Accounts", "initial-access")],
    "cross_system_login": [("T1110", "Brute Force", "credential-access")],  # failed logins on several systems
    "canary_user": [("T1110", "Brute Force", "credential-access")],  # a decoy account was tried
    "admin_login": [("T1078", "Valid Accounts", "persistence")],
    "config_change": [("T1562.004", "Impair Defenses: Disable or Modify System Firewall", "defense-evasion")],
    "defense_impairment": [("T1562", "Impair Defenses", "defense-evasion")],
    "log_silence": [("T1562.006", "Impair Defenses: Indicator Blocking", "defense-evasion")],
    "source_silence": [("T1562.006", "Impair Defenses: Indicator Blocking", "defense-evasion")],
    "ban_bypass": [("T1090", "Proxy", "defense-evasion")],
    "dns_bypass": [("T1071.004", "Application Layer Protocol: DNS", "command-and-control")],
    "doh_bypass": [("T1572", "Protocol Tunneling", "command-and-control")],
    "dns_tunnel": [("T1071.004", "Application Layer Protocol: DNS", "command-and-control"),
                   ("T1048.003", "Exfiltration Over Unencrypted Non-C2 Protocol", "exfiltration")],
    "dns_dga": [("T1568.002", "Dynamic Resolution: Domain Generation Algorithms", "command-and-control")],
    "dns_nxdomain": [("T1568.002", "Dynamic Resolution: Domain Generation Algorithms", "command-and-control")],
    "dns_malicious_blocked": [("T1071.004", "Application Layer Protocol: DNS", "command-and-control")],
    "young_domain": [("T1583.001", "Acquire Infrastructure: Domains", "resource-development")],
    "beaconing": [("T1071", "Application Layer Protocol", "command-and-control")],
    "coordinated_beaconing": [("T1071", "Application Layer Protocol", "command-and-control")],
    "shared_destination": [("T1071", "Application Layer Protocol", "command-and-control")],
    "coordinated_activity": [("T1584.005", "Compromise Infrastructure: Botnet", "resource-development")],
    "proxy_callback": [("T1090", "Proxy", "command-and-control")],
    "suspicious_outbound_port": [("T1571", "Non-Standard Port", "command-and-control")],
    "internal_blocked_outbound": [("T1571", "Non-Standard Port", "command-and-control")],
    "threat_intel_outbound": [("T1071", "Application Layer Protocol", "command-and-control")],
    "threat_feed": [("T1071", "Application Layer Protocol", "command-and-control")],
    "malicious_tls": [("T1573", "Encrypted Channel", "command-and-control")],
    "tor": [("T1090.003", "Proxy: Multi-hop Proxy", "command-and-control")],
    "proxyware": [("T1090", "Proxy", "command-and-control")],
    "tunnel_service": [("T1572", "Protocol Tunneling", "command-and-control")],
    "remote_access_tool": [("T1219", "Remote Access Tools", "command-and-control")],
    "oast_callback": [("T1102", "Web Service", "command-and-control")],
    "threat_intel_inbound": [("T1595", "Active Scanning", "reconnaissance")],
    "crowdsec": [("T1595", "Active Scanning", "reconnaissance")],
    "ids": [("T1190", "Exploit Public-Facing Application", "initial-access")],
    "lateral_movement": [("T1021", "Remote Services", "lateral-movement")],
    "internal_pivot": [("T1021", "Remote Services", "lateral-movement")],
    "infection_spread": [("T1210", "Exploitation of Remote Services", "lateral-movement")],
    "arp_spoofing": [("T1557.002", "Adversary-in-the-Middle: ARP Cache Poisoning", "credential-access")],
    "unifi_evil_twin": [("T1557", "Adversary-in-the-Middle", "credential-access")],
    "unifi_rogue_dhcp": [("T1557.003", "Adversary-in-the-Middle: DHCP Spoofing", "credential-access")],
    "cert_changed": [("T1557", "Adversary-in-the-Middle", "credential-access")],
    "new_device": [("T1200", "Hardware Additions", "initial-access")],
    "canary": [("T1046", "Network Service Discovery", "discovery")],
    "exfil_service": [("T1567", "Exfiltration Over Web Service", "exfiltration")],
    "upload_volume": [("T1048", "Exfiltration Over Alternative Protocol", "exfiltration")],
    "volume_spike": [("T1030", "Data Transfer Size Limits", "exfiltration")],
    "unusual_volume": [("T1030", "Data Transfer Size Limits", "exfiltration")],
    "crypto_mining": [("T1496", "Resource Hijacking", "impact")],
    "container_drift": [("T1610", "Deploy Container", "defense-evasion"), ("T1611", "Escape to Host", "privilege-escalation"),
                        ("T1525", "Implant Internal Image", "persistence")],
    "container_new": [("T1610", "Deploy Container", "execution")],
    "attack_chain": [("T1190", "Exploit Public-Facing Application", "initial-access")],
}

# Rules whose alerts do not all point at every technique above: which ones depends on the alert itself (narrow()).
DATA_RULES = ("custom_rule", "container_drift")   # the alert's data decides
SOURCE_RULES = ("port_scan", "host_sweep", "slow_scan")  # the source address decides: from outside or from inside

_TECH = re.compile(r"^(T\d{4}(?:\.\d{3})?)\s*(.*)$", re.I)


def parse_technique(text: str) -> tuple[str, str, str] | None:
    """'T1110.003 Password Spraying @ credential-access' -> (id, name, tactic); None for empty text. Raises ValueError."""
    text = (text or "").strip()
    if not text:
        return None
    body, _, tactic = text.partition("@")
    m = _TECH.match(body.strip())
    if not m:
        raise ValueError(f"'{text}': start with a technique id such as T1110 or T1110.003")
    tactic = tactic.strip().lower().replace(" ", "-") or "command-and-control"
    if tactic not in TACTIC_KEYS:
        raise ValueError(f"'{text}': unknown tactic '{tactic}' - use one of {', '.join(sorted(TACTIC_KEYS))}")
    return m.group(1).upper(), m.group(2).strip() or m.group(1).upper(), tactic


def catalogue() -> dict[str, tuple[str, str]]:
    """Every technique the built-in mapping knows: id -> (name, tactic)."""
    return {tid: (name, tactic) for techs in RULES.values() for tid, name, tactic in techs}


def parse_overrides(text: str) -> dict[str, list[tuple[str, str, str]]]:
    """The override setting ('rule = T1071.001, T1552@credential-access') -> {rule: [techniques]}; [] = off the matrix."""
    from .feature_config import parse_mitre_overrides
    known = catalogue()
    out: dict[str, list[tuple[str, str, str]]] = {}
    for rule, ids in parse_mitre_overrides(text).items():
        techs = []
        for item in ids:
            tid, _, tactic = item.partition("@")
            tid = tid.upper()
            name, default = known.get(tid, (tid, "command-and-control"))
            techs.append((tid, name, tactic if tactic in TACTIC_KEYS else default))
        out[rule] = techs
    return out


def mapping(overrides: str = "") -> dict[str, list[tuple[str, str, str]]]:
    try:
        over = parse_overrides(overrides)
    except ValueError:
        over = {}
    return {**RULES, **over}


def gives_host_access(change: Any) -> bool:
    """Does this container change (drift.compare) hand the container control over the server? Alerts made before the
    change carried the flag itself are read from their text."""
    if not isinstance(change, dict):
        return False
    if "host" in change:
        return bool(change["host"])
    what, text = str(change.get("what") or ""), str(change.get("text") or "")
    new = text.rsplit("→", 1)[-1]
    return (what == "privileged" and text.startswith("now runs privileged")) or \
        (what == "capabilities" and bool(re.search(r"\b(SYS_ADMIN|SYS_PTRACE|SYS_MODULE|ALL|DAC_READ_SEARCH)\b", text))) or \
        (what == "mounts" and " - sensitive: " in text) or \
        (what == "network" and ("network=host" in new or "pid=host" in new)) or \
        (what == "security options" and "unconfined" in text)


def narrow(rule: str, techs: list[tuple[str, str, str]], data: Any = None, src_ip: Any = None,
           internal: Any = None) -> list[tuple[str, str, str]]:
    """The techniques of the built-in mapping that fit this one alert.

    * a scan from an outside address is reconnaissance, one from a device of your own network is discovery
      (without a source address: both);
    * a changed container always is "Deploy Container"; "Escape to Host" only when the change gives it control
      over the server (privileged, a dangerous capability, a sensitive host folder / the Docker socket, the host's
      network or process space, security switched off); "Implant Internal Image" only when it runs another image."""
    if rule in SOURCE_RULES and src_ip and internal is not None:
        inside = bool(internal(src_ip))
        keep = [t for t in techs if (t[2] == "discovery") == inside]
        return keep or techs
    if rule == "container_drift":
        changes = (data or {}).get("changes") if isinstance(data, dict) else None
        changes = changes if isinstance(changes, list) else []
        escape = any(gives_host_access(c) for c in changes)
        image = any(isinstance(c, dict) and c.get("what") == "image" for c in changes)
        keep = [t for t in techs if t[0] == "T1610" or (t[0] == "T1611" and escape) or (t[0] == "T1525" and image)]
        return keep or techs[:1]
    return techs


def techniques(rule: str, data: Any = None, overrides: str = "", src_ip: Any = None,
               internal: Any = None) -> list[tuple[str, str, str]]:
    """The techniques of one alert. A custom rule brings its own (data.mitre); your own mapping (Settings) is taken
    as written; the built-in mapping is narrowed to what fits the alert (narrow())."""
    own = (data or {}).get("mitre") if isinstance(data, dict) else None
    if own:
        try:
            tech = parse_technique(str(own))
            return [tech] if tech else []
        except ValueError:
            return []
    try:
        over = parse_overrides(overrides)
    except ValueError:
        over = {}
    if rule in over:
        return over[rule]
    return narrow(rule, RULES.get(rule, []), data, src_ip, internal)


def candidate_rules(technique: str, tactic: str = "", overrides: str = "") -> list[str]:
    """Rules that can point at this technique (and tactic) - the alerts of these are then checked one by one."""
    out = [r for r, techs in mapping(overrides).items()
           if any(t[0] == technique and (not tactic or t[2] == tactic) for t in techs)]
    return sorted(set(out) | {"custom_rule"})


def alert_matches(a: dict[str, Any], technique: str, tactic: str = "", overrides: str = "", internal: Any = None) -> bool:
    return any(t[0] == technique and (not tactic or t[2] == tactic)
               for t in techniques(a["rule"], a.get("data"), overrides, a.get("src_ip"), internal))


def url(tid: str) -> str:
    return "https://attack.mitre.org/techniques/" + tid.replace(".", "/") + "/"


def matrix(alerts: list[dict[str, Any]], overrides: str = "", labels: dict[str, str] | None = None,
           internal: Any = None) -> dict[str, Any]:
    """alerts: rows with rule, severity, status, n (count of alerts), data and src_ip (optional) -> the matrix for the
    page. A detection in a box is {rule, label, alerts, custom}: custom = the name of your own rule, else None."""
    order = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
    cells: dict[tuple[str, str], dict[str, Any]] = {}
    known = mapping(overrides)
    for a in alerts:
        d = a.get("data") if isinstance(a.get("data"), dict) else {}
        who = (a["rule"], str(d.get("rule_name") or "") if a["rule"] == "custom_rule" else "")
        for tid, name, tactic in techniques(a["rule"], d, overrides, a.get("src_ip"), internal):
            c = cells.setdefault((tactic, tid), {"id": tid, "name": name, "url": url(tid), "alerts": 0, "open": 0,
                                                 "severity": "info", "rules": {}})
            n = int(a.get("n") or 1)
            c["alerts"] += n
            if a.get("status") == "open":
                c["open"] += n
            if order.get(a.get("severity"), 0) > order.get(c["severity"], 0):
                c["severity"] = a["severity"]
            c["rules"][who] = c["rules"].get(who, 0) + n
    # techniques that are covered by a rule but saw no alert: shown dimmed ("watched, quiet")
    for rule, techs in known.items():
        for tid, name, tactic in techs:
            c = cells.setdefault((tactic, tid), {"id": tid, "name": name, "url": url(tid), "alerts": 0, "open": 0,
                                                 "severity": "", "rules": {}})
            c.setdefault("watching", []).append(rule)
    out = []
    for tid, key, label in TACTICS:
        techs = sorted((c for (t, _), c in cells.items() if t == key), key=lambda c: (-c["alerts"], c["id"]))
        for c in techs:
            c["rules"] = [{"rule": r, "label": (f"Custom rule: {custom}" if custom else (labels or {}).get(r, r)),
                           "alerts": n, "custom": custom or None}
                          for (r, custom), n in sorted(c["rules"].items(), key=lambda x: (-x[1], x[0]))]
            c["watching"] = sorted(set(c.get("watching", [])))
        out.append({"id": tid, "key": key, "label": label, "alerts": sum(c["alerts"] for c in techs), "techniques": techs})
    unmapped = sorted({a["rule"] for a in alerts if not techniques(a["rule"], a.get("data"), overrides, a.get("src_ip"), internal)})
    return {"tactics": out, "unmapped": unmapped}
