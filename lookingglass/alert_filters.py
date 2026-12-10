"""Alert filters: stop (or auto-close) alerts by severity, rule, text, IP / network and source / destination ports.

Logic:
* inside one condition it is always OR: any ticked rule, any listed IP / network; the text condition has its own
  choice: any of the terms (OR) or all of them (AND);
* between the filled-in conditions of one filter: ALL (AND, default) or ANY (OR) - the filter's ``match_mode``;
* between filters: OR - an alert is stopped when any enabled filter matches, so "(A and B) or C" is two filters.
Empty conditions are ignored; a filter without any condition is refused. Filters are cached and re-read after every
change made in the web UI.
Ports: an alert's ports are those of the events behind it (detections.alert_ports). A port condition matches only
when ALL of them are in the list - a mute for port 22 never hides an alert that also hit 3389 - and never for an alert
without known ports.
"""
from __future__ import annotations

import ipaddress
import time
from typing import Any

from . import db, event_filter

SEVERITIES = ["info", "low", "medium", "high", "critical"]
ACTIONS = ("suppress", "close", "severity")  # severity = change it to set_severity (applied before muting)
MODES = ("all", "any")

# every rule that can raise an alert, grouped for the settings page
RULES: dict[str, list[tuple[str, str]]] = {
    "OPNsense firewall": [("port_scan", "Port scan"), ("host_sweep", "Host sweep"),
                          ("internal_blocked_outbound", "Internal host blocked outbound"),
                          ("suspicious_outbound_port", "Suspicious outbound port (Tor, IRC, RDP …)")],
    "Logins & VPN": [("brute_force", "Brute force"), ("success_after_failures", "Login after failed attempts"),
                     ("admin_login", "Login (admin GUI / SSH / API / VPN)"), ("config_change", "Configuration change")],
    "Web server (nginx)": [("web_attack", "Web attack pattern"), ("web_scanner", "Web scanning (many 4xx)")],
    "SWAG & CrowdSec (Docker)": [("fail2ban", "fail2ban banned an address"), ("honeypot", "Honeypot touched"),
                                 ("crowdsec_unreachable", "CrowdSec Local API unreachable")],
    "Suricata / CrowdSec / Q-Feeds": [("ids", "Suricata"), ("crowdsec", "CrowdSec"),
                                      ("threat_intel_outbound", "Device contacted a threat-intel address"),
                                      ("threat_intel_inbound", "Threat-intel address probing you")],
    "DNS": [("dns_tunnel", "DNS tunneling"), ("dns_dga", "DGA / random domains"), ("dns_nxdomain", "NXDOMAIN storm"),
            ("dns_malicious_blocked", "Malicious domain looked up")],
    "Correlation": [("attack_chain", "Attack chain / compromised device"), ("password_spray", "Password spraying"),
                    ("distributed_brute_force", "Distributed brute force"), ("login_new_location", "Login from a new country"),
                    ("beaconing", "Beaconing (regular check-ins)"), ("lateral_movement", "Lateral movement"),
                    ("dns_bypass", "DNS bypass (external DNS)"),
                    ("proxy_callback", "Device connected to an address that attacked the web proxy"),
                    ("ban_bypass", "Banned on SWAG, still let in by the firewall"),
                    ("web_container_trouble", "Web attack, then trouble in the site's container")],
    "Coordinated attacks": [("shared_destination", "Several devices, one suspicious destination"),
                            ("coordinated_activity", "Several devices doing the same thing at once"),
                            ("coordinated_beaconing", "Several devices checking in at the same rhythm"),
                            ("infection_spread", "Spread from one device to the next"),
                            ("internal_pivot", "Attacker pivoting through a device"),
                            ("compromised_login", "Login from a device with signs of compromise"),
                            ("defense_impairment", "Suspicious login, then defences weakened"),
                            ("cross_system_login", "Failed logins on several systems"),
                            ("slow_scan", "Slow scan (spread over hours)"),
                            ("exposed_service", "Risky service reached from the internet")],
    "Risky services": [("proxyware", "Residential proxy / bandwidth sharing"), ("tunnel_service", "Reverse tunnel"),
                       ("oast_callback", "Out-of-band exploit test domain"),
                       ("exfil_service", "Paste site / file drop / bot API"),
                       ("remote_access_tool", "Remote access tool"), ("doh_bypass", "Encrypted DNS (DoH / DoQ)")],
    "Behaviour & ML": [("new_behavior", "New behaviour of a device"), ("odd_hours", "Active at an unusual hour"),
                       ("volume_spike", "Traffic spike of a device"), ("ml_anomaly", "Machine learning anomaly"),
                       ("unusual_volume", "Unusual for this hour of the week"), ("risk_score", "High risk score")],
    "Threat intel & traps": [("threat_feed", "Threat feed match (abuse.ch)"), ("malicious_tls", "Malware TLS fingerprint"),
                             ("tor", "Tor"), ("crypto_mining", "Crypto mining"), ("young_domain", "Newly registered domain"),
                             ("canary", "Canary address touched"), ("canary_user", "Decoy account used"),
                             ("exposure_change", "Port forward / rule change"),
                             ("arp_spoofing", "ARP spoofing")],
    "Devices": [("new_device", "New device")],
    "OPNsense system": [("gateway_down", "Gateway down"), ("gateway_degraded", "Gateway degraded"),
                        ("resource", "Resource usage high"), ("service_stopped", "Service stopped"),
                        ("firmware", "Firmware updates available"), ("log_silence", "Logs stopped arriving"),
                        ("source_silence", "A source went quiet"),
                        ("wan_latency", "WAN much slower than normal"), ("wan_loss", "WAN packet loss")],
    "UniFi": [("unifi_device_offline", "AP / switch offline"), ("unifi_evil_twin", "Foreign AP with your Wi-Fi name"),
              ("unifi_rogue_dhcp", "Rogue DHCP server"), ("unifi_unreachable", "Controller unreachable")],
    "Backups": [("backup_failed", "Backup failed"), ("backup_warning", "Backup finished with warnings"),
                ("backup_overdue", "Backup overdue"), ("backup_repo_problem", "Repository check / prune failed"),
                ("backup_source_unreachable", "Backup tool unreachable")],
    "Unraid": [("unraid_array", "Array problem"), ("unraid_disk", "Disk problem"), ("unraid_disk_errors", "Disk errors"),
               ("unraid_disk_temp", "Disk temperature"), ("unraid_smart", "SMART"), ("unraid_parity", "Parity check"),
               ("unraid_zfs", "ZFS problem"), ("unraid_temp", "Temperature"), ("unraid_ups", "UPS"),
               ("unraid_container_down", "Container stopped"),
               ("unraid_container_restarting", "Container keeps restarting"),
               ("unraid_container_unhealthy", "Container unhealthy"),
               ("unraid_container_errors", "Errors in a container log"), ("unraid_notification", "Unraid notification"),
               ("unraid_unreachable", "Server unreachable")],
    "Container security": [("container_vuln", "Vulnerable packages in a container image"),
                           ("container_drift", "Container setup changed"),
                           ("container_new", "New container")],
    "Exposure & hygiene": [("cert_expiry", "Certificate expires / expired"),
                           ("cert_changed", "Certificate changed unexpectedly"),
                           ("cert_mismatch", "Certificate is for another name"),
                           ("cert_unreachable", "Certificate check: address unreachable"),
                           ("exposure_port", "Open port you did not forward"),
                           ("exposure_vuln", "Vulnerability reported on your public address"),
                           ("fw_rule_hygiene", "Unused / too wide firewall rules")],
    "Traffic & line": [("upload_volume", "Device uploads far more than normal"),
                       ("speedtest_slow", "Speed test: line slower than expected"),
                       ("speedtest_failed", "Speed test keeps failing")],
    "Custom rules": [("custom_rule", "Your own rules (General › Custom rules)")],
}
RULE_NAMES = {r for group in RULES.values() for r, _ in group}
RULE_LABELS = {r: label for group in RULES.values() for r, label in group}

_cache: dict[str, Any] = {"at": None, "filters": []}  # at: time.monotonic() of the last load, None = reload


def invalidate() -> None:
    _cache["at"] = None


def clean(payload: dict[str, Any]) -> dict[str, Any]:
    """Validate a filter coming from the web UI; raises ValueError with a readable message."""
    max_sev = payload.get("max_severity") or None
    if max_sev not in (None, *SEVERITIES):
        raise ValueError("unknown severity")
    rules = sorted({str(r) for r in payload.get("rules") or [] if str(r).strip()})
    if any(len(r) > 60 for r in rules):
        raise ValueError("rule name too long")
    contains = ", ".join(terms(payload.get("contains")))[:300] or None
    match_mode = payload.get("match_mode") or "all"
    text_mode = payload.get("text_mode") or "any"
    if match_mode not in MODES or text_mode not in MODES:
        raise ValueError("unknown match mode")
    nets = parse_nets(payload.get("networks"))
    src_ports, dst_ports = port_text(payload.get("src_ports"), "Source ports"), port_text(payload.get("dst_ports"), "Destination ports")
    action = payload.get("action") or "suppress"
    if action not in ACTIONS:
        raise ValueError("unknown action")
    set_sev = payload.get("set_severity") or None
    if action == "severity" and set_sev not in SEVERITIES:
        raise ValueError("Choose the severity these alerts should get.")
    if action != "severity":
        set_sev = None
    tags = ", ".join(clean_tags(payload.get("tags"))) or None
    if not (max_sev or rules or contains or nets or src_ports or dst_ports or tags):
        raise ValueError("Fill in at least one condition - an empty filter would stop every alert.")
    return {"name": str(payload.get("name") or "").strip()[:100] or None, "enabled": bool(payload.get("enabled", True)),
            "max_severity": max_sev, "rules": rules, "contains": contains,
            "networks": ", ".join(str(n) for n in nets) or None, "action": action, "match_mode": match_mode,
            "text_mode": text_mode, "set_severity": set_sev, "src_ports": src_ports, "dst_ports": dst_ports, "tags": tags}


def clean_tags(value: Any) -> list[str]:
    """Device tags from a list or a comma separated text: lower case letters, digits, - and _ (at most 30 characters,
    20 tags). Raises ValueError."""
    import re
    items = value if isinstance(value, (list, tuple)) else re.split(r"[,;\n]+", str(value or ""))
    out: list[str] = []
    for item in items:
        t = str(item).strip().lower().replace(" ", "-")
        if not t:
            continue
        if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,29}", t):
            raise ValueError(f"tag '{item}': use letters, digits, - and _ (at most 30 characters)")
        if t not in out:
            out.append(t)
    if len(out) > 20:
        raise ValueError("at most 20 tags")
    return out


def alert_tags(data: Any) -> list[str]:
    """The device tags stored with an alert (data.tags)."""
    t = data.get("tags") if isinstance(data, dict) else None
    return [str(x) for x in t] if isinstance(t, list) else []


def port_text(value: Any, label: str) -> str | None:
    """'22 80,8000-8100' -> '22, 80, 8000-8100' (validated), '' -> None"""
    single, ranges = event_filter.ports(str(value or ""), label)
    return ", ".join([str(p) for p in single] + [f"{a}-{b}" for a, b in ranges]) or None


def ports_match(spec: str, alert_ports: dict[str, Any] | None, side: str) -> bool:
    """Every known port of the alert on ``side`` ("src" / "dst") is in ``spec`` - and all of them are known (the alert
    keeps the 5 most frequent ones and how many there are)."""
    p = alert_ports if isinstance(alert_ports, dict) else {}
    have = [x for x in p.get(side) or [] if isinstance(x, int)]
    if not have or (p.get(f"{side}_n") or len(have)) > len(have):
        return False
    try:
        single, ranges = event_filter.ports(spec, "ports")
    except ValueError:
        return False
    return all(x in single or any(a <= x <= b for a, b in ranges) for x in have)


def terms(value: Any) -> list[str]:
    """'wpad, crowdsecurity/http-probing' -> two terms (comma separated)."""
    return [t.strip() for t in str(value or "").split(",") if t.strip()]


def parse_nets(value: Any) -> list[ipaddress._BaseNetwork]:
    out = []
    for part in str(value or "").replace(";", ",").split(","):
        part = part.strip()
        if not part:
            continue
        try:
            out.append(ipaddress.ip_network(part, strict=False))
        except ValueError as exc:
            raise ValueError(f"'{part}' is not an IP address or network (e.g. 192.168.1.20 or 192.168.30.0/24)") from exc
    return out


def matches(f: dict[str, Any], rule: str, severity: str, title: str, description: str,
            src_ip: str | None, dst_ip: str | None, ports: dict[str, Any] | None = None,
            tags: list[str] | None = None) -> bool:
    results: list[bool] = []  # one per filled-in condition
    if severity not in SEVERITIES:  # an alert stored with an unknown severity: compared as info
        severity = "info"
    if f.get("max_severity"):
        results.append(SEVERITIES.index(severity) <= SEVERITIES.index(f["max_severity"]))
    if f.get("min_severity"):  # notification rules: this severity and above
        results.append(SEVERITIES.index(severity) >= SEVERITIES.index(f["min_severity"]))
    if f.get("rules"):
        results.append(rule in f["rules"])
    if f.get("contains"):
        text = f"{title}\n{description}".lower()
        found = [t.lower() in text for t in terms(f["contains"])]
        results.append(all(found) if f.get("text_mode") == "all" else any(found))
    if f.get("networks"):
        nets = f.get("_nets") or parse_nets(f["networks"])
        ips = []
        for ip in (src_ip, dst_ip):
            try:
                ips.append(ipaddress.ip_address(str(ip))) if ip else None
            except ValueError:
                pass
        results.append(any(ip in n for ip in ips for n in nets if ip.version == n.version))
    for side in ("src", "dst"):
        if f.get(f"{side}_ports"):
            results.append(ports_match(f[f"{side}_ports"], ports, side))
    if f.get("tags"):  # the device behind the alert has one of these tags
        results.append(bool({t.strip() for t in str(f["tags"]).split(",") if t.strip()} & set(tags or ())))
    if not results:
        return False
    return any(results) if f.get("match_mode") == "any" else all(results)


async def _filters() -> list[dict[str, Any]]:
    if _cache["at"] is None or time.monotonic() - _cache["at"] > 60:
        rows = await db.pool().fetch("SELECT * FROM alert_filters WHERE enabled ORDER BY id")
        filters = []
        for r in rows:
            f = dict(r)
            try:
                f["_nets"] = parse_nets(f.get("networks"))
            except ValueError:
                continue
            filters.append(f)
        _cache.update(at=time.monotonic(), filters=filters)
    return _cache["filters"]


async def check(rule: str, severity: str, title: str, description: str, src_ip: str | None,
                dst_ip: str | None, kind: str = "mute", ports: dict[str, Any] | None = None,
                tags: list[str] | None = None) -> dict[str, Any] | None:
    """The first enabled filter of ``kind`` ("mute": suppress / close, "severity": change it) matching this alert
    (its hit counter is updated), or None."""
    try:
        filters = await _filters()
    except Exception:  # noqa: BLE001 - table missing during an upgrade etc.: never lose alerts because of a filter
        return None
    for f in filters:
        if (f["action"] == "severity") != (kind == "severity"):
            continue
        if matches(f, rule, severity, title, description, src_ip, dst_ip, ports, tags):
            await db.pool().execute("UPDATE alert_filters SET hits = hits + 1, last_hit = now() WHERE id = $1", f["id"])
            return f
    return None
