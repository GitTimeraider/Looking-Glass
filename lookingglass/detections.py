"""Detection engine: periodic SQL/heuristic rules that turn events into alerts."""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import math
import re
import time
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlsplit

from . import alert_filters, db, event_filter, snooze
from .parsers.common import real_name
from .parsers.filterlog import QFEEDS, QFEEDS_NAME
from .config import Settings, get_settings
from .ingest import STATS
from .parsers.common import is_internal_ip, parse_networks

log = logging.getLogger(__name__)

SEVERITIES = ["info", "low", "medium", "high", "critical"]
# OPNsense services whose outage removes protection or visibility
SECURITY_SERVICES = ("suricata", "crowdsec", "unbound", "dnscrypt", "syslog", "openvpn", "wireguard",
                     "strongswan", "ipsec", "pf", "configd", "qfeeds")

SUSPICIOUS_OUT_PORTS = {
    23: "telnet", 445: "SMB", 135: "MS-RPC", 139: "NetBIOS", 3389: "RDP", 4444: "Metasploit default",
    5555: "ADB", 6667: "IRC", 6697: "IRC/TLS", 1337: "leet/backdoor", 31337: "back orifice", 9001: "Tor OR",
    9030: "Tor dir", 5900: "VNC", 1080: "SOCKS", 3128: "proxy", 8333: "Bitcoin", 3333: "mining pool",
    4242: "mining pool", 14444: "Monero pool", 25: "SMTP (spam?)",
    # what IoT botnets (Mirai and its many successors) use to infect the next device on the internet: a device of yours
    # connecting OUT to these is taking part
    2323: "telnet (alt)", 7547: "TR-069 (router management)", 37215: "Huawei router exploit port",
    52869: "Realtek UPnP exploit port", 8291: "MikroTik Winbox", 2375: "Docker API (unencrypted)",
}
# services that have no business being reachable from the internet: no login at all, or one that is attacked all
# day. Default of Settings › Coordinated attacks › "Risky ports that should not be reachable from the internet".
EXPOSED_PORTS = {
    23: "telnet", 135: "MS-RPC", 139: "NetBIOS", 445: "SMB", 1433: "MS SQL", 1883: "MQTT", 2049: "NFS",
    2375: "Docker API (no login)", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5555: "ADB (Android debug, no login)",
    5900: "VNC", 5985: "WinRM", 6379: "Redis", 8291: "MikroTik Winbox", 9200: "Elasticsearch", 11211: "memcached",
    11434: "Ollama (AI model API, no login)", 27017: "MongoDB", 7547: "TR-069",
}


# Was a connection ALLOWED? The firewall's own verdict, or another source's pass / allow.
ALLOWED_ROW = "((source = 'firewall' AND action = 'pass') OR (source <> 'firewall' AND action IN ('pass', 'allow')))"
# An outbound NAT log line ("nat out on pppoe0 ...", outbound NAT rule with logging on) is a connection that got its
# public address and left - often the only line logged for it, because the LAN pass rule does not log. Counted as
# allowed unless the firewall also logged a block for it.
FW_NAT_OUT = "(source = 'firewall' AND action IN ('nat', 'binat') AND direction = 'out')"
FW_BLOCK_ROW = "(source = 'firewall' AND action IN ('block', 'drop'))"
# per group of events (src, dst, ...)
ALLOWED_AGG = (f"(bool_or({ALLOWED_ROW}) OR (bool_or({FW_NAT_OUT}) AND NOT bool_or({FW_BLOCK_ROW})))")
FW_BLOCKED_AGG = f"count(*) FILTER (WHERE {FW_BLOCK_ROW})"
# a blocked packet that tries to open a connection (or is not TCP); out-of-state packets (ACK / RST: a device closing
# sessions the firewall already forgot, e.g. after waking from standby) are no scan
FW_PROBE = "(data->>'tcpflags' IS NULL OR data->>'tcpflags' !~ '[AR]')"
FW_RULE_AGG = "max(data->>'label') FILTER (WHERE source = 'firewall' AND action IN ('block', 'drop'))"


def verdict(passed: bool, fw_blocked: int = 0, rule: str | None = None) -> str:
    """'ALLOWED' / 'blocked by the OPNsense firewall (rule "x", 12×)' / 'not blocked as far as the log shows' - for
    alert texts. Only a logged block is "blocked": a connection seen without a pass or block line (a Suricata record,
    a 'match' / 'rdr' line, a pass rule without logging) is not called blocked."""
    if passed:
        return "ALLOWED"
    if fw_blocked:
        return f"blocked by the OPNsense firewall ({f'rule “{rule}”, ' if rule else ''}{fw_blocked}×)"
    return "not blocked as far as the log shows (no pass or block line logged for it)"


def was_blocked(passed: bool, fw_blocked: int = 0) -> bool:
    """The firewall logged a block for it and no pass: only then is an alert marked (and titled) blocked."""
    return bool(fw_blocked) and not passed


# remote admin / file sharing: what ransomware and worms use to spread inside a network (MITRE T1021)
LATERAL_PORTS = {22: "SSH", 23: "telnet", 135: "RPC", 139: "NetBIOS", 445: "SMB", 3389: "RDP", 5900: "VNC",
                 5985: "WinRM", 5986: "WinRM", 2375: "Docker API", 2376: "Docker API",
                 # Android debug bridge: open without a login on many TV boxes - how the Kimwolf botnet (2026) took over
                 # devices from INSIDE home networks, coming in through residential proxy apps
                 5555: "ADB"}

# alerts that count for combinations (corroboration, attack chains, risk score): open ones, and the ones a device
# keeps silent (Devices page › settings: stored closed with close_reason 'muted', never shown as open)
COUNTS_SQL = "(status = 'open' OR close_reason = 'muted')"
# attack stages for attack_chains (rule names per stage, in order)
EXTERNAL_CHAIN = [("Recon", {"port_scan", "host_sweep", "web_scanner", "threat_intel_inbound", "honeypot"}),
                  ("Attack", {"web_attack", "ids", "crowdsec", "fail2ban", "brute_force", "password_spray",
                              "distributed_brute_force"}),
                  ("Access", {"success_after_failures", "admin_login", "login_new_location", "canary_user"}),
                  # the web proxy answered an attack and the site's container got into trouble right after; or the
                  # login was followed by changes that weaken the defences
                  ("Impact", {"web_container_trouble", "defense_impairment"})]
INTERNAL_CHAIN = [("Threat sign", {"threat_intel_outbound", "dns_malicious_blocked", "dns_dga", "ids",
                                   "threat_feed", "malicious_tls", "young_domain", "crypto_mining", "new_behavior",
                                   "ml_anomaly", "proxyware", "oast_callback"}),
                  ("Command & control", {"beaconing", "suspicious_outbound_port", "dns_tunnel", "dns_bypass",
                                         "internal_blocked_outbound", "tor", "proxy_callback", "tunnel_service",
                                         "doh_bypass", "exfil_service", "remote_access_tool"}),
                  ("Spreading / theft", {"port_scan", "host_sweep", "lateral_movement", "password_spray", "brute_force",
                                         "canary", "honeypot", "arp_spoofing", "volume_spike", "slow_scan",
                                         "cross_system_login", "infection_spread", "internal_pivot", "canary_user",
                                         "compromised_login", "defense_impairment"})]
# signs of a compromise on their own: one of these (at any severity) makes a chain worth an alert. The other chain rules
# are behaviour heuristics (beaconing, traffic spike, new behaviour ...): a chain of only those needs one of them rated
# high or critical. Not medium: two of them on one device lift each other to medium ("also seen: open alerts"), and a
# time server checked every few minutes plus a game download is not "a compromised device".
STRONG_CHAIN_RULES = {"threat_intel_outbound", "dns_malicious_blocked", "dns_dga", "ids", "threat_feed",
                      "malicious_tls", "crypto_mining", "dns_tunnel", "tor", "lateral_movement", "canary", "arp_spoofing",
                      "port_scan", "host_sweep", "password_spray", "brute_force", "web_attack", "crowdsec", "honeypot",
                      "distributed_brute_force", "success_after_failures", "login_new_location", "threat_intel_inbound",
                      "proxy_callback", "web_container_trouble", "proxyware", "oast_callback", "tunnel_service",
                      "slow_scan", "infection_spread", "internal_pivot", "canary_user", "compromised_login",
                      "defense_impairment", "cross_system_login"}

# a name from a better source replaces one from a worse source, never the other way round
NAME_RANK = {"manual": 100, "opnsense": 90, "unifi-alias": 70, "dnsmasq-static": 60, "unifi": 45, "dhcp": 50, "wireguard": 40, "dns": 30, "arp": 20}


def name_rank(source: str) -> int:
    return NAME_RANK.get(source, NAME_RANK["dhcp"] if source.startswith("dhcp") else 10)


async def device_info(ip: str | None) -> dict[str, Any] | None:
    """Name / MAC / vendor of a local device from the device list, for alert context."""
    if not ip:
        return None
    try:
        row = await db.pool().fetchrow(
            "SELECT mac, hostname, vendor, notes, device_type, conn_type, conn_where, conn_signal, tags FROM devices "
            "WHERE ip = $1::inet OR $1::inet = ANY(ips) ORDER BY last_seen DESC LIMIT 1", ip)
    except Exception:  # noqa: BLE001 - invalid ip text etc.
        return None
    if not row:
        return None
    return {k: row[k] for k in ("mac", "hostname", "vendor", "notes", "device_type", "conn_type", "conn_where", "conn_signal",
                                "tags") if row[k]}


def who(ip: str | None, dev: dict[str, Any] | None = None) -> str:
    if not ip:
        return "an unknown client"
    name = (dev or {}).get("hostname")
    return f"{name} ({ip})" if name else ip


# ------------------------------------------------------------------ severity ---
# One policy for every rule (README "How severity is decided"):
#   what got through  - blocked internet traffic is background noise; allowed / successful traffic matters
#   where it comes from - inside the network is worse than the internet
#   corroboration       - other sources saying the same about the same IP push it up
#   confidence          - the size of a scan (number of ports, hits) is not a severity by itself
def bump(severity: str, steps: int) -> str:
    return SEVERITIES[max(0, min(len(SEVERITIES) - 1, SEVERITIES.index(severity) + steps))]


class Rating:
    """A severity plus the plain-language reasons for it (shown with the alert)."""

    def __init__(self, base: str, why: str, sticky: bool = False) -> None:
        # sticky: rules that look at each new batch of events only - keep the highest level seen
        self.severity, self.why, self.sticky = base, [why], sticky

    def up(self, reason: str, steps: int = 1) -> "Rating":
        self.severity = bump(self.severity, steps)
        self.why.append(f"↑ {reason}")
        return self

    def down(self, reason: str, steps: int = 1) -> "Rating":
        self.severity = bump(self.severity, -steps)
        self.why.append(f"↓ {reason}")
        return self

    def cap(self, level: str, reason: str) -> "Rating":
        """At most ``level`` - e.g. traffic that was blocked is never critical, however much else points at the device."""
        if SEVERITIES.index(self.severity) > SEVERITIES.index(level):
            self.severity = level
            self.why.append(f"≤ {level}: {reason}")
        return self

    def note(self, reason: str) -> "Rating":
        """Context that does not change the level."""
        self.why.append(reason)
        return self

    def text(self) -> str:
        return f"Severity {self.severity}: " + "; ".join(self.why) + "."


# blocked threat traffic from one device in 24h that no longer looks like a stray ad / link: malware calling home.
# Counted in separate 10-minute periods and different addresses: one page load fires many retries within seconds -
# that is one visit, not persistence.
REPEAT_PERIODS, REPEAT_TARGETS = 6, 5

# alerts built from the same events must not confirm each other
RULE_FAMILIES = [{"brute_force", "success_after_failures", "admin_login", "password_spray", "distributed_brute_force",
                  "login_new_location", "cross_system_login", "canary_user", "compromised_login"},
                 {"port_scan", "host_sweep", "internal_blocked_outbound", "slow_scan"},
                 # alerts made of other alerts about the same device
                 {"infection_spread", "internal_pivot", "lateral_movement"}]


IDS_ALERT = "(source = 'suricata' AND action IN ('alert', 'drop', 'blocked', 'reject'))"


def ids_wanted(sev: int, sids: int) -> str:
    """Settings › OPNsense limits of the hits Suricata alerts are made of: $sev = highest stored severity, $sids =
    ignored SIDs (the query parameter numbers)."""
    return f"severity <= ${sev} AND NOT coalesce(data->>'sid', '') = ANY(${sids}::text[])"


# level per stored severity (priority 1 -> 2, 2 -> 3, 3 -> 4) and how many hits from one internet address in 24h
# make it an alert - fewer is background noise, as for Q-Feeds
IDS_LEVELS = {0: "critical", 1: "critical", 2: "high", 3: "medium", 4: "low"}
IDS_INBOUND_MIN = 20


def _private(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.is_private or a in ipaddress.ip_network("100.64.0.0/10")


async def evidence(ip: str | None, rule: str, hours: int = 24, dst: str | None = None) -> dict[str, Any]:
    """What else is known about one IP in the last ``hours``: traffic that got through and other threat signals.

    Other alerts about the IP count as a sign only when they are related or serious on their own: about the same
    remote address ``dst``, or rated high / critical, or not blocked. A blocked lookup / connection rated low or
    medium (a stray ad, a link to a listed site) is the blocklist doing its job and says nothing about an unrelated
    connection of the same device. Nor does a rule you closed as false positive for this address in the last 30 days."""
    if not ip:
        return {}
    pool = db.pool()
    try:
        row = await pool.fetchrow(
            "SELECT count(*) FILTER (WHERE source = 'firewall' AND action = 'pass' AND direction = 'in') AS fw_pass, "
            "count(*) FILTER (WHERE source = 'nginx' AND action ~ '^http_[23]') AS web_ok, "
            "count(*) FILTER (WHERE action = 'login_success') AS login_ok, "
            # Suricata: alerts only (not eve flow / dns / tls records); priority 1-2 that got through count, a dropped or
            # priority-3 (policy / info) hit only when it keeps happening - like the Q-Feeds hits below
            f"count(*) FILTER (WHERE {IDS_ALERT} AND action = 'alert' AND data->>'priority' IN ('1', '2')) AS ids, "
            f"count(*) FILTER (WHERE {IDS_ALERT}) AS ids_all, "
            f"count(DISTINCT date_bin('10 minutes', ts, 'epoch')) FILTER (WHERE {IDS_ALERT}) AS ids_periods, "
            f"count(*) FILTER (WHERE {QFEEDS}) AS qfeeds, "
            f"count(DISTINCT date_bin('10 minutes', ts, 'epoch')) FILTER (WHERE {QFEEDS}) AS qf_periods, "
            f"count(DISTINCT dst_ip) FILTER (WHERE {QFEEDS}) AS qf_targets, "
            "count(*) FILTER (WHERE source = 'crowdsec') AS crowdsec "
            "FROM events WHERE src_ip = $1::inet AND ts > now() - make_interval(hours => $2)", ip, hours)
        others = await pool.fetch(
            # acknowledged = you looked at it and know it: no longer a sign that something else is wrong
            f"SELECT a.id, a.rule, a.title FROM alerts a WHERE (a.src_ip = $1::inet OR a.dst_ip = $1::inet) AND {COUNTS_SQL} "
            "AND NOT (a.rule = ANY($2::text[])) AND a.last_seen > now() - make_interval(hours => $3) "
            "AND a.rule NOT IN ('new_device', 'admin_login', 'config_change', 'port_scan', 'host_sweep', 'attack_chain', 'risk_score', "
            "'shared_destination', 'coordinated_activity', 'coordinated_beaconing', 'compromised_login', 'defense_impairment') "
            # a threat-intel / CrowdSec / Suricata alert rated low or info is "blocked / handled / policy noise": no sign
            # that anything else is wrong (rated higher, it is: repeated, not blocked, or a serious signature)
            "AND NOT (a.rule IN ('threat_intel_outbound', 'threat_intel_inbound', 'crowdsec', 'ids') AND a.severity IN ('low', 'info')) "
            # blocked and not serious: only when it is about the same remote address
            "AND (a.dst_ip IS NOT DISTINCT FROM $4::inet AND $4::inet IS NOT NULL "
            "     OR a.severity IN ('high', 'critical') OR NOT coalesce((a.data->>'blocked')::boolean, false)) "
            "AND NOT EXISTS (SELECT 1 FROM alerts f WHERE f.rule = a.rule AND f.close_reason = 'false_positive' "
            "                AND f.src_ip = $1::inet AND f.last_seen > now() - interval '30 days') "
            "ORDER BY a.id DESC",
            ip, sorted(next((f for f in RULE_FAMILIES if rule in f), {rule})), hours, dst)
    except Exception:  # noqa: BLE001 - invalid IP text etc.
        return {}
    out = dict(row) if row else {}
    # Q-Feeds lists the OUTSIDE address, so a hit says that address is bad. For a device of yours Q-Feeds blocked it:
    # one visit (an ad, a stray link, a retry burst) is Q-Feeds doing its job - only a device that keeps coming back
    # (as for its own threat_intel_outbound alert) is a sign that something on it is wrong
    if out.get("qfeeds") and _private(ip) and not (out.get("qf_periods", 0) >= REPEAT_PERIODS
                                                   or out.get("qf_targets", 0) >= REPEAT_TARGETS):
        out["qfeeds"] = 0
    if out.get("ids_periods", 0) >= REPEAT_PERIODS:
        out["ids"] = out.get("ids_all", 0)
    # the threat-intel alerts are made of the Q-Feeds hits counted above: one sign, not two
    others = [r for r in others
              if not (out.get("qfeeds") and r["rule"] in ("threat_intel_outbound", "threat_intel_inbound"))]
    out["other_alerts"] = sorted({r["rule"] for r in others})
    # which alerts exactly (newest per rule), so the reason can be checked: "threat_feed #1291"
    out["other_refs"] = sorted({r["rule"]: f"{r['rule']} #{r['id']}" for r in reversed(others)}.values())
    return out


def threat_signals(ev: dict[str, Any]) -> list[str]:
    """Independent signs that a host is compromised / malicious (for corroboration)."""
    sig = [f"{ev[k]} {label}" for k, label in (("ids", "Suricata alert(s)"), ("qfeeds", "threat-intel hit(s)")) if ev.get(k)]
    if ev.get("other_alerts"):
        sig.append("open alerts: " + ", ".join((ev.get("other_refs") or ev["other_alerts"])[:5]))
    return sig


def corroborate(r: Rating, ev: dict[str, Any], max_steps: int = 2) -> Rating:
    sig = threat_signals(ev)
    if sig:
        r.up("also seen by other sources in the last 24h (" + "; ".join(sig) + ")", min(len(sig), max_steps))
    return r


async def blocked_threat_history(src: str) -> tuple[int, int, int]:
    """(attempts, distinct 10-minute periods, distinct addresses) of threat traffic from one device that Q-Feeds blocked
    in the last 24h."""
    r = await db.pool().fetchrow("SELECT count(*) n, count(DISTINCT date_bin('10 minutes', ts, 'epoch')) p, "
                                 f"count(DISTINCT dst_ip) t FROM events WHERE {QFEEDS} "
                                 "AND src_ip = $1::inet AND ts > now() - interval '24 hours'", src)
    return r["n"], r["p"], r["t"]


def repeated(r: Rating, hits: int, periods: int, targets: int) -> Rating:
    """One step up when a device keeps coming back to blocked threat addresses - one visit is usually an ad or a stray
    link, however many retries it fires."""
    if periods >= REPEAT_PERIODS or targets >= REPEAT_TARGETS:
        why = f"in {periods} separate 10-minute periods" if periods >= REPEAT_PERIODS else f"to {targets} different addresses"
        r.up(f"repeated: blocked threat traffic {why} in the last 24h ({hits} attempt(s), {targets} address(es)) - "
             "can be malware calling home; check which program on the device does it")
    return r


async def ids_history(src: str, signature: str, max_sev: int, ignore: list[str]) -> tuple[int, int, int]:
    """(hits, distinct 10-minute periods of this signature, distinct signatures) of Suricata hits from one device in 24h."""
    r = await db.pool().fetchrow(
        "SELECT count(*) FILTER (WHERE message = $4) n, "
        "count(DISTINCT date_bin('10 minutes', ts, 'epoch')) FILTER (WHERE message = $4) p, count(DISTINCT message) s "
        f"FROM events WHERE {IDS_ALERT} AND {ids_wanted(1, 2)} AND src_ip = $3::inet AND ts > now() - interval '24 hours'",
        max_sev, ignore, src, signature)
    return r["n"], r["p"], r["s"]


async def alert_ports(filters: dict[str, Any] | None, since: datetime) -> dict[str, Any] | None:
    """The most frequent source / destination ports of the events behind an alert (the same filters and time span its
    Events button uses), for the alert list. Only for alerts tied to an address - the IP index keeps it cheap."""
    if not filters or not any(filters.get(k) for k in ("ip", "src", "dst")):
        return None
    try:
        where, args = event_filter.build({**filters, "start": since.isoformat()})
    except ValueError:
        return None
    r = await db.pool().fetchrow(
        f"WITH ev AS (SELECT src_port, dst_port FROM events WHERE {' AND '.join(where)} ORDER BY ts DESC LIMIT 5000) "
        "SELECT (SELECT array_agg(p ORDER BY n DESC, p) FROM (SELECT src_port p, count(*) n FROM ev WHERE src_port IS NOT NULL "
        "GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 5) a) src, (SELECT count(DISTINCT src_port) FROM ev) src_n, "
        "(SELECT array_agg(p ORDER BY n DESC, p) FROM (SELECT dst_port p, count(*) n FROM ev WHERE dst_port IS NOT NULL "
        "GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 5) b) dst, (SELECT count(DISTINCT dst_port) FROM ev) dst_n", *args)
    if not r or not (r["src_n"] or r["dst_n"]):
        return None
    return {"src": list(r["src"] or []), "src_n": r["src_n"], "dst": list(r["dst"] or []), "dst_n": r["dst_n"],
            "at": datetime.now(timezone.utc).isoformat()}


# keys of alerts.data written by others, not by the detection: an update by raise_alert (which replaces data with what
# the detection sees now) keeps them - notified = which notification rules mailed it already (notify.py; losing it
# mailed the same alert again after every detection run), auto_block / auto_quarantine = the automatic block or quarantine
# (blocking.py; losing it did it again after you had ended it), triage / triage_running = the AI's verdict, or that it is
# looking, triage_skip = why it has none (ai_triage.py; losing it triaged the same alert over and over and others never got their turn), reopened = when
# and why a closed alert came back (the alerts page shows it)
KEEP_DATA = ("jsonb_strip_nulls(jsonb_build_object('notified', data->'notified', 'auto_block', data->'auto_block', "
             "'auto_quarantine', data->'auto_quarantine', 'triage', data->'triage', 'triage_running', data->'triage_running', "
             "'triage_skip', data->'triage_skip', "
             "'reopened', data->'reopened'))")


async def raise_alert(rule: str, severity: str | Rating, title: str, fingerprint: str, description: str = "",
                      src_ip: str | None = None, dst_ip: str | None = None, data: dict | None = None,
                      count: int = 1, mode: str = "add", events: dict[str, Any] | None = None,
                      span: tuple[Any, Any] | None = None, blocked: bool | str = False, silent: bool = False) -> None:
    """Create an alert or update the matching open one (dedupe by fingerprint within 24h).

    ``severity``: a level, or a Rating whose reasons are added to the description. A Rating of a windowed rule is
    re-evaluated on every run (it covers the last 24 hours), so its level replaces the stored one; plain levels and
    sticky Ratings only raise it.
    ``events``: Event-search filters that show the events behind the alert (default: the source IP);
    the alerts page links to them for the alert's time span. The device name of ``src_ip`` is added.
    ``span``: (first, last) time of the events behind it, when they can lie outside the alert's own time span - events
    pulled from an API carry the time the tool saw them, which can be long before Looking Glass raised the alert.
    ``blocked``: the traffic behind it was blocked (True, or the reason: "Q-Feeds blocked it") - never critical then,
    however much confirms it; only your own severity rules (Alerts › Filters) can still set critical.
    ``silent``: the device has this kind of alert set to "silent" (Devices page): stored as closed (close_reason
    'muted') so it is never shown as open or notified, but it still counts for combinations - corroboration
    (``evidence``), attack chains and the risk score read muted alerts too (COUNTS_SQL)."""
    pool = db.pool()
    data = dict(data or {})
    if blocked:
        reason = blocked if isinstance(blocked, str) else "the traffic was blocked"
        data["blocked"] = True  # attack chains of blocked alerts only are capped too
        if isinstance(severity, Rating):
            severity.cap("high", reason)
        elif severity == "critical":
            severity = "high"
    rated = isinstance(severity, Rating)
    keep_max = not rated or severity.sticky
    if rated:
        data["severity_why"] = severity.why
        description = (description + "\n\n" if description else "") + severity.text()
        severity = severity.severity
    if events is None and (src_ip or dst_ip):
        events = {"ip": src_ip or dst_ip}
    if events:
        data["events"] = {k: v for k, v in events.items() if v not in (None, "")}
    dev = await device_info(src_ip)
    if dev:
        data["device"] = dev
        name = dev.get("hostname")
        if name and name not in title:  # "192.168.1.20" -> "laptop (192.168.1.20)"
            title = re.sub(rf"(?<![\d.:]){re.escape(src_ip)}(?![\d.:])", f"{name} ({src_ip})", title, count=1)
        if dev.get("conn_where") and "Connected to:" not in description:
            # UniFi knows where the device is: say so, and how to cut it off right there
            signal = f", signal {dev['conn_signal']} dBm" if dev.get("conn_signal") else ""
            description = (description + "\n\n" if description else "") + (
                f"Connected to: {dev['conn_where']}{signal} (UniFi). To cut it off quickly: UniFi Network › Client Devices › "
                f"{name or dev.get('mac')} › Block, or an OPNsense firewall rule for {src_ip}.")
    # the tags of the devices behind it (Devices › tags): alert filters and notification rules can match them
    tags = list((dev or {}).get("tags") or [])
    if dst_ip and (dst_dev := await device_info(dst_ip)) and dst_dev.get("tags"):
        tags = list(dict.fromkeys(tags + list(dst_dev["tags"])))
    if tags:
        data["tags"] = tags
    row = await pool.fetchrow(
        "SELECT id, severity, status, "
        # 'silent' is also set by a silent sighting of an alert you closed yourself: only 'muted' was never closed by you
        "data ? 'filter' OR data ? 'auto_closed' OR (data ? 'silent' AND close_reason = 'muted') AS by_filter, "
        "CASE WHEN data->'severity_override' ? 'by' THEN data->'severity_override'->>'from' END AS own_severity, "
        "data->>'events_from' AS ev_from, data->>'events_to' AS ev_to, data->'ports' AS ports, created_at "
        "FROM alerts WHERE fingerprint = $1 "
        "AND last_seen > now() - interval '24 hours' ORDER BY id DESC LIMIT 1", fingerprint)
    if span and all(span):
        # widened over every sighting: the update below replaces data
        # UTC with milliseconds ("...T13:10:34.123Z"): every browser parses it, and it sorts as text
        first, last = (t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z"
                       if hasattr(t, "astimezone") else str(t) for t in span)
        data["events_from"] = min(first, row["ev_from"]) if row and row["ev_from"] else first
        data["events_to"] = max(last, row["ev_to"]) if row and row["ev_to"] else last
    # ports of its events (refreshed at most every 10 minutes - the update below replaces data); filters can match them
    old_ports = row["ports"] if row else None
    if old_ports and old_ports.get("at", "") > (datetime.now(timezone.utc) - timedelta(minutes=10)).isoformat():
        data["ports"] = old_ports
    else:
        since = min(t for t in (row["created_at"] if row else datetime.now(timezone.utc),
                                datetime.fromisoformat(data["events_from"].replace("Z", "+00:00")) if data.get("events_from") else None)
                    if t is not None) - timedelta(minutes=15)
        if ports := await alert_ports(data.get("events"), since):
            data["ports"] = ports
        elif old_ports:
            data["ports"] = old_ports
    # your own severity rules (Alerts › Filters › "Change the severity") come first; mute filters see the result
    if ov := await alert_filters.check(rule, severity, title, description, src_ip, dst_ip, kind="severity",
                                    ports=data.get("ports"), tags=tags):
        if ov["set_severity"] != severity:
            label = ov.get("name") or f"filter #{ov['id']}"
            data["severity_override"] = {"from": severity, "to": ov["set_severity"], "filter": {"id": ov["id"], "name": ov.get("name")}}
            data["severity_why"] = list(data.get("severity_why") or []) + [f"→ set to {ov['set_severity']} by your rule “{label}” (was {severity})"]
            description += f"\n\nSeverity set to {ov['set_severity']} by your alert rule “{label}” (was {severity})."
            severity = ov["set_severity"]
            keep_max = False  # your choice replaces the stored level, also downwards
    status = "open"
    if not silent and (sn := await snooze.check(rule, src_ip, dst_ip)):
        # a snooze / maintenance window covers it (Alerts › Snooze…): stored like a silent alert - not shown as open,
        # not mailed, still counted for attack chains and the risk score
        silent = True
        data["snoozed"] = sn
        if "Snoozed:" not in description:
            description += f"\n\nSnoozed: “{sn['name']}” was active - stored without showing or mailing it."
    if silent:
        data["silent"] = True
        if row and row["status"] != "closed":
            silent = False  # already open (muted later): leave the alert you see as it is
        else:
            status = "closed"
    if flt := await alert_filters.check(rule, severity, title, description, src_ip, dst_ip, ports=data.get("ports"),
                                        tags=tags):
        if flt["action"] == "suppress":
            log.debug("alert '%s' stopped by filter %s", title, flt["id"])
            return
        status = "closed"  # "create as closed": kept for reference, never shown as open
        data["filter"] = {"id": flt["id"], "name": flt.get("name")}
    if silent and row:  # a muted alert that keeps happening (or one you closed): collect the sightings, stays closed
        count_sql = "count + $2" if mode == "add" else "GREATEST(count, $2)"
        await pool.execute(f"UPDATE alerts SET last_seen = now(), count = {count_sql}, severity = $3, description = $4, "
                           f"data = $5 || {KEEP_DATA}, close_reason = coalesce(close_reason, 'muted') WHERE id = $1",
                           row["id"], count, max(row["severity"], severity, key=SEVERITIES.index) if keep_max else severity,
                           description, data)
        return
    if row and row["status"] == "closed" and status != "closed":
        # You closed it: it stays closed while it keeps happening (it only collects the new sightings), unless it gets
        # WORSE than when you closed it. After 24 quiet hours it can come back as a new alert. A mute filter that closed
        # it and has since been removed / paused, or closed automatically because the problem went away: back to open.
        # Lowered by hand before it was closed: compared with the detection's own level, which has not changed.
        before = max(row["severity"], row["own_severity"] or row["severity"], key=SEVERITIES.index)
        worse = SEVERITIES.index(severity) > SEVERITIES.index(before)
        if not (worse or row["by_filter"]):
            count_sql = "count + $2" if mode == "add" else "GREATEST(count, $2)"
            await pool.execute(f"UPDATE alerts SET last_seen = now(), count = {count_sql} WHERE id = $1", row["id"], count)
            return
        if worse:
            why = f"the severity rose from {before} to {severity} after it was closed"
            description += f"\n\nRe-opened: {why}."
        else:
            why = "it happened again, and it had been closed or muted automatically"
        reopened = {"at": datetime.now(timezone.utc).isoformat(), "from": before, "to": severity, "why": why}
        await pool.execute("UPDATE alerts SET status = 'open', close_reason = NULL, "
                           "data = (coalesce(data, '{}'::jsonb) - 'filter' - 'auto_closed' - 'silent') "
                           "|| jsonb_build_object('reopened', $2::jsonb) WHERE id = $1", row["id"], reopened)
        log.info("ALERT re-opened [%s] %s", severity, title)
    if row:
        sev = max(row["severity"], severity, key=SEVERITIES.index) if keep_max else severity
        if blocked and sev == "critical" and "severity_override" not in data:  # stored before the cap existed
            sev = "high"
        count_sql = "count + $2" if mode == "add" else "GREATEST(count, $2)"
        await pool.execute(
            # the title too: it can say what changed
            f"UPDATE alerts SET last_seen = now(), count = {count_sql}, severity = $3, description = $4, data = $5 || {KEEP_DATA}, "
            f"status = CASE WHEN $6 = 'closed' THEN 'closed' ELSE status END, title = $7 WHERE id = $1",
            row["id"], count, sev, description, data, status, title)
        return
    close_reason = "muted" if silent else None
    if status == "open" and (fp := await known_false_positive(rule, fingerprint, dst_ip, severity)):
        # the same alert (same rule, device, port and remote address) you closed as false positive before, and no
        # worse than then: your verdict stands (Settings › Behaviour & ML › Repeats of a false positive)
        when = fp["closed_at"].astimezone(timezone.utc).strftime("%Y-%m-%d")
        data["repeat_of"] = {"id": fp["origin"], "last": fp["id"], "action": fp["action"]}
        note = f"Same as alert #{fp['origin']}, which you closed as false positive ({when})"
        if fp["action"] == "close":
            status, close_reason = "closed", "known_false_positive"
            description += f"\n\n{note}: stored as closed, not notified."
        else:
            data["severity_why"] = list(data.get("severity_why") or []) + [f"→ info: {note.lower()}"]
            description += f"\n\n{note}: lowered from {severity} to info."
            severity = "info"
    await pool.execute(
        "INSERT INTO alerts (rule, severity, title, description, src_ip, dst_ip, count, fingerprint, data, status, close_reason) "
        "VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        rule, severity, title, description, src_ip, dst_ip, count, fingerprint, data, status, close_reason)
    log.info("ALERT%s [%s] %s", " (silent)" if silent else " (known false positive)" if close_reason == "known_false_positive"
             else "", severity, title)


async def known_false_positive(rule: str, fingerprint: str, dst_ip: str | None, severity: str) -> dict[str, Any] | None:
    """The last alert with this fingerprint you closed as false positive (or that was closed as a repeat of one) in
    the last ``fp_repeat_days`` days, when the new one is no worse and - if both have one - about the same remote
    address. None when the setting is off."""
    s = get_settings()
    action = getattr(s, "fp_repeat", "close")
    if action not in ("close", "info"):
        return None
    days = max(1, int(getattr(s, "fp_repeat_days", 30) or 30))
    try:
        row = await db.pool().fetchrow(
            "SELECT id, severity, last_seen AS closed_at, coalesce((data->'repeat_of'->>'id')::bigint, id) AS origin "
            "FROM alerts WHERE rule = $1 AND fingerprint = $2 AND status = 'closed' "
            "AND close_reason IN ('false_positive', 'known_false_positive') "
            "AND last_seen > now() - make_interval(days => $3) "
            "AND ($4::inet IS NULL OR dst_ip IS NULL OR dst_ip = $4::inet) ORDER BY id DESC LIMIT 1",
            rule, fingerprint, days, dst_ip)
    except Exception:  # noqa: BLE001 - invalid IP text etc.: never lose an alert because of this
        return None
    if not row or SEVERITIES.index(severity) > SEVERITIES.index(row["severity"] if row["severity"] in SEVERITIES else "info"):
        return None
    return {**dict(row), "action": action}


async def close_alerts(rule: str, fingerprints: list[str], why: str) -> None:
    """Close the open / acknowledged alerts of ``rule`` with these fingerprints because the problem went away by
    itself (marked auto_closed: if it happens again, ``raise_alert`` opens the alert again)."""
    rows = await db.pool().fetch(
        "UPDATE alerts SET status = 'closed', close_reason = 'resolved', data = coalesce(data, '{}') || $3::jsonb, "
        "description = coalesce(description, '') || $4 WHERE rule = $1 AND fingerprint = ANY($2::text[]) "
        "AND status <> 'closed' RETURNING title", rule, fingerprints, {"auto_closed": True},
        f"\n\nClosed automatically: {why}.")
    for r in rows:
        log.info("%s - alert closed (%s)", r["title"], why)


def offline_for(seconds: float) -> str:
    """"12 minutes" / "40 seconds" - how long something was down, for alert texts."""
    m = int(seconds // 60)
    return f"{m} minute{'s' if m != 1 else ''}" if m else f"{int(seconds)} seconds"


def login_target(source: str, host: str | None, programs: Any = None) -> str:
    """Which system a login went to, for titles: "Tower (webGUI)", "UniFi controller", "OPNsense (sshd)"."""
    prog = next((p for p in programs or [] if p), None)
    if source == "unifi":
        return "UniFi controller"
    if source == "vpn":
        return f"VPN ({prog})" if prog else "VPN"
    name = host or "OPNsense"
    return f"{name} ({prog})" if prog and prog != name else name


def login_system(source: str, host: str | None, unraid_hosts: set[str]) -> str | None:
    """Which system a login went to, for the "trusted device" settings: "unraid", "opnsense" or None (VPN, UniFi)."""
    if source != "auth":
        return None
    return "unraid" if host and host.strip().lower() in unraid_hosts else "opnsense"


async def unraid_hosts() -> set[str]:
    """Names an Unraid server's logins carry as host: its name in Settings and the host name in its URL (short and full)."""
    names: set[str] = set()
    try:
        rows = await db.pool().fetch("SELECT name, url FROM unraid_servers")
    except Exception:  # noqa: BLE001 - table missing on a very old database
        return names
    for r in rows:
        if r["name"]:
            names.add(r["name"].strip().lower())
        hostname = (urlsplit(r["url"] or "").hostname or "").lower()
        if hostname and not _is_ip(hostname):
            names.update({hostname, hostname.split(".")[0]})
    return names


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


async def trusted_device(ip: str) -> bool:
    """The address belongs to a device marked trusted on the Devices page."""
    try:
        return bool(await db.pool().fetchval(
            "SELECT trusted FROM devices WHERE ip = $1::inet OR $1::inet = ANY(ips) ORDER BY last_seen DESC LIMIT 1", ip))
    except Exception:  # noqa: BLE001
        return False


def entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    return -sum(c / len(s) * math.log2(c / len(s)) for c in counts.values())


def ignored_domain(domain: str, ignore: list[str]) -> bool:
    """``domain`` is one of the ``ignore`` domains or a subdomain of one."""
    d = domain.lower().rstrip(".")
    return any(d == i or d.endswith("." + i) for i in ignore)


def ignore_list(csv: str) -> list[str]:
    return [p.strip().lower().strip(".").removeprefix("*.") for p in (csv or "").replace(";", ",").split(",") if p.strip()]


def dga_like(domain: str) -> bool:
    """<random>.<tld>: a long, high-entropy first label. With hyphens, the longest part counts (echo-prod-3f9a1c.example
    is a named service with an id, not a generated name). Deeper names are covered by the tunneling check."""
    label = domain.split(".")[0]
    if domain.count(".") > 2 or label.startswith("xn--"):
        return False
    part = max(label.split("-"), key=len)
    return len(part) >= 16 and entropy(part) >= 3.6


def registered_domain(domain: str) -> str:
    parts = domain.rstrip(".").split(".")
    if len(parts) >= 3 and len(parts[-2]) <= 3 and len(parts[-1]) == 2:  # co.uk, com.au, ...
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


async def track_devices(devices: list[dict[str, Any]], origin: str, mark_online: bool = False) -> None:
    """Upsert devices (from ARP, DHCP leases or DHCP logs) and alert on MAC addresses never seen before.

    ``mark_online``: the list is a complete snapshot of present devices (ARP table) -> others become offline.
    """
    pool = db.pool()
    if dismissed := await db.kv_get(DISMISSED_KEY):
        # devices you deleted: the same old lease that OPNsense still lists does not bring them back; any real sign of
        # them (ARP, UniFi, a DHCP request, a renewed or new lease) does
        keep = [d for d in devices if not (origin.startswith("dhcp-") and d["mac"] in dismissed
                                            and dismissed[d["mac"]] == (d.get("lease_expires") or ""))]
        back = {d["mac"] for d in keep} & set(dismissed)
        if back:
            await db.kv_set(DISMISSED_KEY, {k: v for k, v in dismissed.items() if k not in back})
        devices = keep
    if mark_online:  # WireGuard peers are never in the ARP table: their state comes from the WireGuard status
        await pool.execute("UPDATE devices SET online = false WHERE online AND NOT (mac = ANY($1::text[])) "
                           "AND mac NOT LIKE 'wg:%'", [d["mac"] for d in devices])
    if not devices:
        return
    first_run = not await pool.fetchval("SELECT EXISTS (SELECT 1 FROM devices)")
    for d in devices:
        d["hostname"] = real_name(d.get("hostname"))
        source = (d.get("name_source") or origin) if d["hostname"] else None
        new = await pool.fetchval(
            "INSERT INTO devices (mac, ip, hostname, vendor, interface, sources, lease_type, lease_expires, online, "
            "name_source, name_rank, conn_type, conn_where, conn_signal, conn_seen, ips, hwaddr) "
            "VALUES ($1, $2, $3, $4, $5, ARRAY[$6::text], $7, $8, $9, $10, $11, $12, $13, $14, "
            "CASE WHEN $12::text IS NOT NULL THEN now() END, $15::inet[], $16) "
            "ON CONFLICT (mac) DO UPDATE SET ip = COALESCE(EXCLUDED.ip, devices.ip), ips = COALESCE(EXCLUDED.ips, devices.ips), "
            "hwaddr = COALESCE(EXCLUDED.hwaddr, devices.hwaddr), "
            "hostname = CASE WHEN EXCLUDED.hostname IS NOT NULL AND EXCLUDED.name_rank >= devices.name_rank "
            "THEN EXCLUDED.hostname ELSE devices.hostname END, "
            "name_source = CASE WHEN EXCLUDED.hostname IS NOT NULL AND EXCLUDED.name_rank >= devices.name_rank "
            "THEN EXCLUDED.name_source ELSE devices.name_source END, "
            "name_rank = GREATEST(devices.name_rank, CASE WHEN EXCLUDED.hostname IS NOT NULL THEN EXCLUDED.name_rank ELSE 0 END), "
            "vendor = COALESCE(EXCLUDED.vendor, devices.vendor), "
            "interface = COALESCE(EXCLUDED.interface, devices.interface), "
            "sources = (SELECT array_agg(DISTINCT s) FROM unnest(devices.sources || EXCLUDED.sources) s), "
            "lease_type = COALESCE(EXCLUDED.lease_type, devices.lease_type), "
            "lease_expires = COALESCE(EXCLUDED.lease_expires, devices.lease_expires), "
            "conn_type = COALESCE(EXCLUDED.conn_type, devices.conn_type), "
            "conn_where = COALESCE(EXCLUDED.conn_where, devices.conn_where), "
            "conn_signal = CASE WHEN EXCLUDED.conn_type IS NOT NULL THEN EXCLUDED.conn_signal ELSE devices.conn_signal END, "
            "conn_seen = COALESCE(EXCLUDED.conn_seen, devices.conn_seen), "
            "online = devices.online OR EXCLUDED.online, last_seen = now() "
            "RETURNING (xmax = 0)", d["mac"], d.get("ip"), d.get("hostname") or None, d.get("vendor") or None,
            d.get("interface") or None, origin, d.get("lease_type"), d.get("lease_expires"), bool(d.get("online")),
            source, name_rank(source) if source else 0, d.get("conn_type"), d.get("conn_where"), d.get("conn_signal"),
            d.get("ips"), d.get("hwaddr"))
        # OPNsense itself (a new interface) and a WireGuard peer (you configured it in OPNsense) are no unknown device
        if new and not first_run and not d["mac"].startswith(("if:", "wg:")):
            await raise_alert(
                "new_device", Rating("low", "an unknown MAC address appeared - usually a new phone, guest or randomised "
                                            "Wi-Fi address; mark it trusted on the Devices page when you know it",
                                     sticky=True),
                f"New device on network: {d['mac']} ({d.get('hostname') or d.get('ip') or '?'})",
                f"new_device:{d['mac']}",
                description=f"A MAC address never seen before appeared via {origin}: "
                            f"ip={d.get('ip')} hostname={d.get('hostname')} vendor={d.get('vendor')} interface={d.get('interface')}. "
                            "Verify it is a known device (intruder / rogue device check) and mark it trusted on the Devices page.",
                src_ip=d.get("ip"), data={k: v for k, v in d.items() if v is not None})


async def absorb_ip_devices(mac: str, ips: list[str], old_keys: list[str] | tuple = ()) -> None:
    """``ips`` belong to the device ``mac`` (an OPNsense interface): behaviour learned under one of them and the devices
    ``old_keys`` are merged into it - their learned behaviour (profile, hourly features) moves along - and removed."""
    keys = list(ips) + [k for k in old_keys if k != mac]
    if not keys:
        return
    async with db.pool().acquire() as con, con.transaction():
        # a device type / own settings you gave a merged entry move along when the device has none
        await con.execute(
            "UPDATE devices m SET device_type = COALESCE(m.device_type, (SELECT d.device_type FROM devices d WHERE "
            "d.mac = ANY($2::text[]) AND d.mac <> $1 AND d.device_type IS NOT NULL ORDER BY d.last_seen DESC LIMIT 1)), "
            "limits = CASE WHEN m.limits <> '{}'::jsonb THEN m.limits ELSE COALESCE((SELECT d.limits FROM devices d "
            "WHERE d.mac = ANY($2::text[]) AND d.mac <> $1 AND d.limits <> '{}'::jsonb ORDER BY d.last_seen DESC LIMIT 1), "
            "m.limits) END WHERE m.mac = $1", mac, keys)
        await con.execute(
            "INSERT INTO device_profile (key, kind, value, first_seen, last_seen, hits) "
            "SELECT $1, kind, value, min(first_seen), max(last_seen), sum(hits) FROM device_profile "
            "WHERE key = ANY($2::text[]) GROUP BY kind, value "
            "ON CONFLICT (key, kind, value) DO UPDATE SET first_seen = LEAST(device_profile.first_seen, EXCLUDED.first_seen), "
            "last_seen = GREATEST(device_profile.last_seen, EXCLUDED.last_seen), hits = device_profile.hits + EXCLUDED.hits",
            mac, keys)
        await con.execute("DELETE FROM device_profile WHERE key = ANY($1::text[])", keys)
        await con.execute(
            "INSERT INTO device_hourly (key, hour, ip, features) SELECT DISTINCT ON (hour) $1, hour, ip, features "
            "FROM device_hourly WHERE key = ANY($2::text[]) ORDER BY hour ON CONFLICT (key, hour) DO NOTHING", mac, keys)
        await con.execute("DELETE FROM device_hourly WHERE key = ANY($1::text[])", keys)
        await con.execute("DELETE FROM devices WHERE mac = ANY($1::text[]) AND mac <> $2", list(old_keys), mac)


# kv key: MAC -> the lease expiry it had when you deleted it ("" = none). That lease does not bring the device back.
DISMISSED_KEY = "devices:dismissed"


async def delete_devices(keys: list[str]) -> None:
    """Remove devices and what was learned about them (a device that comes back starts as a new one). A DHCP lease
    OPNsense keeps listing for a device that is gone does not bring it back; a renewed / new lease does."""
    if not keys:
        return
    leases = {r["mac"]: r["lease_expires"] or "" for r in await db.pool().fetch(
        "SELECT mac, lease_expires FROM devices WHERE mac = ANY($1::text[]) "
        "AND mac NOT LIKE 'if:%' AND EXISTS (SELECT 1 FROM unnest(sources) s WHERE s LIKE 'dhcp-%')", keys)}
    if leases:
        await db.kv_set(DISMISSED_KEY, {**(await db.kv_get(DISMISSED_KEY) or {}), **leases})
    async with db.pool().acquire() as con, con.transaction():
        await con.execute("DELETE FROM device_profile WHERE key = ANY($1::text[])", keys)
        await con.execute("DELETE FROM device_hourly WHERE key = ANY($1::text[])", keys)
        await con.execute("DELETE FROM devices WHERE mac = ANY($1::text[])", keys)


async def device_upkeep(remove_days: int) -> int:
    """With ``remove_days`` > 0, devices not seen for that long are removed - except the ones you marked trusted, named
    yourself, wrote notes for, gave a type or their own settings, and OPNsense's own interfaces.
    Returns the number removed."""
    pool = db.pool()
    removed: list[str] = []
    if remove_days > 0:
        removed = [r["mac"] for r in await pool.fetch(
            "SELECT mac FROM devices WHERE last_seen < now() - make_interval(days => $1) AND NOT trusted "
            "AND name_source IS DISTINCT FROM 'manual' AND coalesce(btrim(notes), '') = '' AND limits = '{}' AND device_type IS NULL "
            "AND mac NOT LIKE 'if:%'",
            remove_days)]
        await delete_devices(removed)
        if removed:
            log.info("removed %d device(s) not seen for %d days", len(removed), remove_days)
    return len(removed)


def wireguard_ips(allowed: Any) -> list[str]:
    """The tunnel addresses of a WireGuard peer: the single-host entries (/32, /128) of its allowed IPs
    ("10.8.0.2/32, fd00::2/128"); a routed network behind the peer is no address of its own. IPv4 first."""
    parts = allowed if isinstance(allowed, list) else re.split(r"[,\s]+", str(allowed or ""))
    ips = []
    for p in parts:
        try:
            net = ipaddress.ip_network(str(p).strip(), strict=False)
        except ValueError:
            continue
        if net.num_addresses == 1:
            ips.append(net.network_address)
    return [str(ip) for ip in sorted(set(ips), key=lambda ip: (ip.version, ip))]


async def track_wireguard_peers(peers: list[dict[str, Any]]) -> None:
    """WireGuard peers (no MAC, never in the ARP table or a lease) as devices under ``wg:<tunnel IP>``. The live status
    sets online / offline; a peer that is offline is only added when it is not listed yet, so its "last seen" stays the
    last time it was connected. A peer removed from OPNsense goes offline (and is removed like any other device)."""
    pool = db.pool()
    keys = [p["mac"] for p in peers]
    known = {r["mac"] for r in await pool.fetch("SELECT mac FROM devices WHERE mac = ANY($1::text[])", keys)}
    await track_devices([p for p in peers if p.get("online") or p["mac"] not in known], origin="wireguard")
    await pool.execute("UPDATE devices SET online = false WHERE online AND mac LIKE 'wg:%' AND NOT (mac = ANY($1::text[]))",
                       [p["mac"] for p in peers if p.get("online")])


async def dhcp_listener(events: list[dict[str, Any]]) -> None:
    devices = [{"mac": e["data"]["mac"], "ip": e.get("dst_ip"), "hostname": e["data"].get("hostname")}
               for e in events if e.get("source") == "dhcp" and isinstance(e.get("data"), dict) and e["data"].get("mac")]
    await track_devices(devices, origin="dhcp")


class DetectionEngine:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self._last_events_at = time.time()
        self._ran: dict[str, float] = {}
        self._svc_down: dict[str, float] = {}  # service name -> first seen stopped (time.time()), see check_services
        from .behavior import Behavior  # local imports: those modules use the helpers of this one
        from .crosslink import CrossLink
        from .intel import Intel
        self.behavior = Behavior(settings, self.internal)
        self.intel = Intel(settings)
        self.crosslink = CrossLink(settings, self.internal)
        from .coordination import Coordination
        from .services import ServiceWatch
        self.coordination = Coordination(settings, self.internal, self.crosslink)
        self.services = ServiceWatch(settings, self.internal)

    async def run(self) -> None:
        await asyncio.sleep(20)
        while True:
            started = time.monotonic()
            for rule in (self.port_scan, self.host_sweep, self.brute_force, self.success_after_failures,
                         self.external_admin_login, self.web_attacks, self.web_scanner, self.ids_alerts,
                         self.crowdsec_alerts, self.fail2ban_bans, self.honeypot_hits, self.proxy_callbacks, self.ban_bypass,
                         self.web_container_trouble, self.qfeeds_hits, self.dns_anomalies,
                         self.internal_blocked_outbound, self.suspicious_outbound_ports, self.config_changes,
                         self.password_spray, self.distributed_brute_force, self.login_location, self.dns_bypass,
                         self.beaconing, self.lateral_movement, self.slow_scan, self.exposed_services,
                         self.canary_users, self.risky_services,
                         self.threat_intel, self.canary, self.arp_spoofing, self.young_domains,
                         self.behavior_profiles, self.behavior_hourly, self.behavior_cleanup,
                         self.system_health, self.wan_quality, self.log_silence, self.source_silence,
                         # devices acting together / moving on (coordination.py): after the rules whose alerts they read
                         self.compromised_logins, self.coordinated, self.attack_chains, self.risk_scores):
                try:
                    await rule()
                except Exception:  # noqa: BLE001
                    log.exception("detection rule %s failed", rule.__name__)
            elapsed = time.monotonic() - started
            await asyncio.sleep(max(5, self.settings.detection_interval - elapsed))  # live setting

    # -------------------------------------------------------- helpers ---
    async def _watermark(self, rule: str) -> tuple[int, int]:
        """Return (last processed event id, current max id) for incremental rules."""
        pool = db.pool()
        current = await pool.fetchval("SELECT COALESCE(max(id), 0) FROM events")
        last = await db.kv_get(f"wm:{rule}")
        if last is None:
            last = await pool.fetchval("SELECT COALESCE(min(id), 1) - 1 FROM events WHERE ts > now() - interval '1 hour'") or 0
            last = min(last, current)
        return int(last), int(current)

    async def _commit(self, rule: str, current: int) -> None:
        await db.kv_set(f"wm:{rule}", current)

    def internal(self, ip: Any) -> bool:
        return is_internal_ip(ip, parse_networks(self.settings.internal_networks))

    # ----------------------------------------------------- network rules ---
    async def port_scan(self) -> None:
        rows = await db.pool().fetch(
            "SELECT src_ip, count(DISTINCT dst_port) AS ports, count(DISTINCT dst_ip) AS hosts, count(*) AS hits, "
            "array_agg(DISTINCT dst_port ORDER BY dst_port) FILTER (WHERE dst_port IS NOT NULL) AS port_list "
            f"FROM events WHERE source = 'firewall' AND action = 'block' AND ts > now() - interval '10 minutes' AND {FW_PROBE} "
            "AND src_ip IS NOT NULL GROUP BY src_ip HAVING count(DISTINCT dst_port) >= 15")
        for r in rows:
            ip = str(r["src_ip"])
            internal = self.internal(ip)
            if not (sev := await self.rate_scan(ip, internal, "port_scan")):
                continue
            await raise_alert(
                "port_scan", sev, f"{'Internal' if internal else 'External'} port scan from {ip} ({r['ports']} ports)",
                f"port_scan:{ip}", src_ip=ip, events={"source": "firewall", "ip": ip, "action": "block"}, count=r["hits"], mode="max",
                blocked="the firewall blocked the scanned ports",
                description=f"{ip} hit {r['ports']} distinct blocked ports on {r['hosts']} host(s) in 10 minutes "
                            f"({r['hits']} packets). Sample ports: {list(r['port_list'] or [])[:30]}."
                            + (" Source is INTERNAL - possible compromised host / lateral movement." if internal else ""),
                data={"ports": r["ports"], "hosts": r["hosts"], "hits": r["hits"]})

    async def host_sweep(self) -> None:
        rows = await db.pool().fetch(
            "SELECT src_ip, dst_port, count(DISTINCT dst_ip) AS hosts, count(*) AS hits FROM events "
            f"WHERE source = 'firewall' AND action = 'block' AND ts > now() - interval '10 minutes' AND {FW_PROBE} "
            "AND src_ip IS NOT NULL GROUP BY src_ip, dst_port HAVING count(DISTINCT dst_ip) >= 10")
        for r in rows:
            ip = str(r["src_ip"])
            if not (sev := await self.rate_scan(ip, self.internal(ip), "host_sweep")):
                continue
            await raise_alert(
                "host_sweep", sev,
                f"Host sweep from {ip} on port {r['dst_port']} ({r['hosts']} hosts)", f"host_sweep:{ip}:{r['dst_port']}", events={"source": "firewall", "ip": ip, "port": r["dst_port"]},
                src_ip=ip, count=r["hits"], mode="max", blocked="the firewall blocked the sweep",
                description=f"{ip} tried port {r['dst_port']} on {r['hosts']} different hosts within 10 minutes.")

    async def rate_scan(self, ip: str, internal: bool, rule: str) -> Rating | None:
        """Scans and sweeps: the number of ports / hosts does not matter, what got through and who scans does.
        None = no alert: a blocked scan from the internet is background noise every public IP gets, unless the scanner
        also logged in or got successful answers from an attack on your web server."""
        ev = await evidence(ip, rule)
        if internal:
            # a device inside scanning the network: compromised host, malware spreading, or an admin tool / NAS scanner
            return corroborate(Rating("medium", "scan from INSIDE the network (compromised device, or a scanner tool)"), ev)
        r = Rating("low", "scan from the internet - background noise every public IP gets")
        if ev.get("fw_pass"):
            # an open port (port forward / hosted service) lets every scanner in - that alone is not an escalation
            r.note(f"{ev['fw_pass']} connection(s) from this IP reached an open port in the last 24h (normal for a hosted "
                   "service)")
        if ev.get("login_ok"):
            r.up("and it LOGGED IN successfully", 2)
        elif "web_attack" in ev.get("other_alerts", []) and ev.get("web_ok"):
            r.up("and it also attacked your web server and got successful responses")
        else:
            return None
        return r

    async def internal_blocked_outbound(self) -> None:
        rows = await db.pool().fetch(
            "SELECT src_ip, count(*) AS hits, count(DISTINCT dst_ip) AS dsts, "
            "array_agg(DISTINCT dst_port) FILTER (WHERE dst_port IS NOT NULL) AS ports FROM events "
            "WHERE source = 'firewall' AND action = 'block' AND ts > now() - interval '10 minutes' "
            "AND src_ip IS NOT NULL AND dst_ip IS NOT NULL GROUP BY src_ip HAVING count(DISTINCT dst_ip) >= 25")
        for r in rows:
            ip = str(r["src_ip"])
            if not self.internal(ip):
                continue
            rating = corroborate(Rating("low", "outbound traffic that the firewall blocked - often a policy or a "
                                                "misconfigured device, sometimes malware beaconing"), await evidence(ip, "internal_blocked_outbound"))
            await raise_alert(
                "internal_blocked_outbound", rating, f"Internal host {ip} blocked towards {r['dsts']} destinations",
                f"int_blocked:{ip}", src_ip=ip, events={"source": "firewall", "ip": ip, "action": "block"}, count=r["hits"], mode="max",
                blocked="the firewall blocked it", description=f"Internal host {ip} was blocked {r['hits']} times towards {r['dsts']} destinations in 10 "
                            f"minutes (ports {list(r['ports'] or [])[:20]}). Could be malware beaconing, a misconfigured "
                            "device or a blocked policy.")

    async def suspicious_outbound_ports(self) -> None:
        last, current = await self._watermark("susp_ports")
        rows = await db.pool().fetch(
            f"SELECT src_ip, dst_ip, dst_port, count(*) AS hits, {ALLOWED_AGG} AS passed, {FW_BLOCKED_AGG} AS fw_blocked, "
            f"{FW_RULE_AGG} AS fw_rule FROM events WHERE id > $1 AND id <= $2 "
            "AND source = 'firewall' AND dst_port = ANY($3::int[]) AND src_ip IS NOT NULL "
            "GROUP BY src_ip, dst_ip, dst_port", last, current, list(SUSPICIOUS_OUT_PORTS))
        for r in rows:
            src, dst = str(r["src_ip"]), str(r["dst_ip"])
            if not self.internal(src) or self.internal(dst):
                continue
            passed, blocked = r["passed"], was_blocked(r["passed"], r["fw_blocked"])
            how = verdict(passed, r["fw_blocked"], r["fw_rule"])
            rating = Rating("low", f"the connection was {how}") if blocked else \
                Rating("medium", "the connection was ALLOWED out" if passed else f"the connection was {how}")
            rating.sticky = True
            corroborate(rating, await evidence(src, "suspicious_outbound_port", dst=dst))
            await raise_alert(
                "suspicious_outbound_port", rating,
                f"{src} → {dst}:{r['dst_port']} ({SUSPICIOUS_OUT_PORTS[r['dst_port']]}) "
                + ("blocked" if blocked else "ALLOWED" if passed else "seen"),
                f"susp_port:{src}:{r['dst_port']}", src_ip=src, events={"source": "firewall", "ip": src, "port": r["dst_port"]}, dst_ip=dst, count=r["hits"],
                blocked=blocked and f"the connection was {how}",
                description=f"Internal host {src} connected to external {dst} on port {r['dst_port']} "
                            f"({SUSPICIOUS_OUT_PORTS[r['dst_port']]}): {how}.")
        await self._commit("susp_ports", current)

    # -------------------------------------------------------- auth rules ---
    async def brute_force(self) -> None:
        rows = await db.pool().fetch(
            "SELECT src_ip, source, coalesce(host, '') AS host, count(*) AS hits, "
            "array_agg(DISTINCT username) FILTER (WHERE username IS NOT NULL) AS users, "
            "array_agg(DISTINCT program) FILTER (WHERE program IS NOT NULL) AS programs "
            "FROM events WHERE action = 'login_failed' AND ts > now() - interval '15 minutes' AND src_ip IS NOT NULL "
            "GROUP BY src_ip, source, coalesce(host, '') HAVING count(*) >= 5")
        for r in rows:
            ip = str(r["src_ip"])
            if self.internal(ip):
                rating = corroborate(Rating("high", "password guessing from INSIDE the network"), await evidence(ip, "brute_force"), 1)
            else:
                # failed attempts from the internet: annoying but harmless - unless one succeeds (separate critical alert)
                rating = Rating("medium", "failed password guessing from the internet - nothing got in, but the service is "
                                          "reachable from outside")
            target = login_target(r["source"], r["host"], r["programs"])
            await raise_alert(
                "brute_force", rating, f"Brute force against {target} from {ip} ({r['hits']} failures)",
                f"brute_force:{r['source']}:{r['host']}:{ip}", src_ip=ip, events={"source": r["source"], "ip": ip, "action": "login_failed"}, count=r["hits"], mode="max",
                description=f"{r['hits']} failed logins from {ip} in 15 minutes. Usernames tried: {list(r['users'] or [])[:20]}.")

    async def success_after_failures(self) -> None:
        rows = await db.pool().fetch(
            "SELECT s.src_ip, s.username, s.source, s.host, s.program, max(s.ts) AS ts, (SELECT count(*) FROM events f "
            "WHERE f.action = 'login_failed' AND f.src_ip = s.src_ip AND f.ts BETWEEN s.ts - interval '1 hour' AND s.ts) AS failures "
            "FROM events s WHERE s.action = 'login_success' AND s.ts > now() - interval '10 minutes' AND s.src_ip IS NOT NULL "
            "GROUP BY s.src_ip, s.username, s.source, s.host, s.program, s.ts")
        for r in rows:
            if r["failures"] >= 3:
                ip = str(r["src_ip"])
                if not self.internal(ip):
                    rating = Rating("critical", "a login from the INTERNET succeeded after failed attempts - possible "
                                                "guessed password")
                elif r["failures"] >= 5:
                    rating = Rating("high", f"{r['failures']} failures before success from inside - more than typos")
                else:
                    rating = Rating("medium", "from inside the network with few failures - often just mistyped passwords")
                rating.sticky = True
                await raise_alert(
                    "success_after_failures", rating,
                    f"Successful login to {login_target(r['source'], r['host'], [r['program']])} for '{r['username']}' "
                    f"from {ip} after {r['failures']} failures",
                    f"succ_after_fail:{ip}:{r['username']}", src_ip=ip, events={"ip": ip, "action": "login_failed,login_success"}, mode="max",
                    description="A login succeeded right after a series of failures - possible password guessing success. "
                                "Verify this login was legitimate.")

    async def external_admin_login(self) -> None:
        last, current = await self._watermark("ext_login")
        rows = await db.pool().fetch(
            "SELECT src_ip, username, source, program, host, count(*) AS n FROM events WHERE id > $1 AND id <= $2 "
            "AND action = 'login_success' AND src_ip IS NOT NULL GROUP BY 1, 2, 3, 4, 5", last, current)
        quiet = {k for k, on in (("opnsense", getattr(self.settings, "login_quiet_trusted_opnsense", False)),
                                 ("unraid", getattr(self.settings, "login_quiet_trusted_unraid", False))) if on}
        unraid = await unraid_hosts() if quiet and rows else set()
        for r in rows:
            ip = str(r["src_ip"])
            internal = self.internal(ip)
            vpn = r["source"] == "vpn"
            # Settings › Data & detection: logins from a trusted device inside the network raise nothing
            if internal and login_system(r["source"], r["host"], unraid) in quiet and await trusted_device(ip):
                continue
            if internal:
                rating = Rating("info", "login from inside the network")
            elif vpn:
                rating = Rating("low", "VPN users log in from the internet by design")
            else:
                rating = Rating("high", "an admin interface (web GUI / SSH / API) accepted a login from the INTERNET - it "
                                        "should normally only be reachable from inside or through the VPN")
            rating.sticky = True
            target = login_target(r["source"], r["host"], [r["program"]])
            await raise_alert(
                "admin_login", rating,
                f"{'Login' if internal or vpn else 'Login from EXTERNAL address'} to {target}: '{r['username']}' from {ip}",
                f"login:{r['host'] or r['source']}:{ip}:{r['username']}", src_ip=ip, events={"ip": ip, "action": "login_success"},
                count=r["n"], description=("VPN login." if vpn else f"Administrative login to {target}.") +
                                          ("" if internal else " The source is a public IP address."))
        await self._commit("ext_login", current)

    async def config_changes(self) -> None:
        last, current = await self._watermark("config")
        rows = await db.pool().fetch(
            "SELECT host, program, message, ts, username, host(src_ip) ip, data->'config' cfg FROM events "
            "WHERE id > $1 AND id <= $2 AND action = 'config_change' LIMIT 50", last, current)
        for r in rows:
            cfg = r["cfg"] or {}
            where = r["host"] or "firewall"
            if not cfg:  # a log line without the OPNsense audit details
                configd = (r["program"] or "").lower().startswith("configd")
                # every OPNsense save also makes configd log "[uuid] trigger config changed event" - nothing in it says
                # what or who; the audit line of the same save does, and makes its own alert
                if configd and await db.pool().fetchval(
                        "SELECT 1 FROM events WHERE action = 'config_change' AND data ? 'config' AND host IS NOT DISTINCT "
                        "FROM $1 AND ts BETWEEN $2::timestamptz - interval '2 minutes' "
                        "AND $2::timestamptz + interval '2 minutes' LIMIT 1",
                        r["host"], r["ts"]):
                    continue
                hint = ("\n\nThis line from OPNsense's configd does not say what was changed or by whom - that is in "
                        "OPNsense's audit log line of the same save, which did not arrive. OPNsense › System › Settings › "
                        "Logging › Remote: edit the Looking Glass destination and leave Applications empty (or include "
                        "'audit'). Until then: System › Configuration › History shows the change.") if configd else ""
                await raise_alert("config_change", "info", f"Configuration change on {where}", f"config:{r['host']}",
                                  events={"action": "config_change", "host": r["host"]},
                                  description=r["message"][:1000] + hint)
                continue
            # what was changed and by whom go in the title, so an alert filter can match them ("Nginx", "admin", …)
            who = (f" by {r['username']}" if r["username"] else "") + (f" (as {cfg['by']})" if cfg.get("by") else "") + \
                  (f" from {r['ip']}" if r["ip"] else "")
            part = cfg.get("label") or cfg.get("area") or "?"
            await raise_alert(
                "config_change", "info", f"Configuration change on {where}: {part}{who}",
                f"config:{r['host']}:{cfg.get('area')}:{r['username']}", src_ip=r["ip"],
                events={"action": "config_change", "host": r["host"], **({"user": r["username"]} if r["username"] else {})},
                data={"config": cfg},
                description=f"Changed: {part}{' › ' + cfg['detail'] if cfg.get('detail') else ''} (via {cfg.get('path')}). "
                            f"Changed by: {r['username'] or 'the system (no user)'}{' from ' + r['ip'] if r['ip'] else ''}. "
                            f"Each save is a backup in System › Configuration › History, where you can compare it with the "
                            f"previous version. Log line: {r['message'][:600]}")
        await self._commit("config", current)

    # --------------------------------------------------------- web rules ---
    # Web attacks / scanners from the internet that got nowhere (every request answered 4xx / 5xx, or blocked by
    # CrowdSec / a WAF) are background noise every public web server gets - like a blocked port scan. Settings ›
    # Data & detection › "Web attacks / scanners from the internet": only when something got through (default), also
    # every failed RCE / SQL injection attempt, or everything. From inside the network: always.
    WEB_REAL_TAGS = ["path_traversal", "sqli", "xss", "rce", "sensitive_file", "scanner_probe"]  # not scanner_ua alone

    def _web_ok_sql(self) -> str:
        return "'^http_[23]'" if getattr(self.settings, "web_success_codes", "2xx") == "2xx+3xx" else "'^http_2'"

    def _web_ok_label(self) -> str:
        return "2xx/3xx" if getattr(self.settings, "web_success_codes", "2xx") == "2xx+3xx" else "2xx"

    async def web_attacks(self) -> None:
        last, current = await self._watermark("web_attacks")
        rows = await db.pool().fetch(
            "SELECT src_ip, tag, count(*) AS hits, array_agg(DISTINCT message) AS samples, "
            "bool_or(program = 'swag') AS swag, bool_or(coalesce(program, '') <> 'swag') AS opnsense, "
            f"count(*) FILTER (WHERE action ~ {self._web_ok_sql()}) AS ok_hits FROM ("
            "  SELECT src_ip, message, action, program, jsonb_array_elements_text(data->'tags') AS tag FROM events "
            "  WHERE id > $1 AND id <= $2 AND source = 'nginx' AND jsonb_typeof(data->'tags') = 'array' "
            # honeypot hits have their own rule (honeypot_hits)
            "  AND jsonb_array_length(data->'tags') > 0) t WHERE tag <> 'honeypot' GROUP BY src_ip, tag", last, current)
        mode = getattr(self.settings, "web_internet_alerts", "through")
        need = max(1, int(getattr(self.settings, "web_through_min", 1) or 1))
        for r in rows:
            ip = str(r["src_ip"]) if r["src_ip"] else "unknown"
            inside = bool(r["src_ip"]) and self.internal(ip)
            # a scanner user agent on its own is a visit: a successful answer to it is the page, not a breach
            through = r["ok_hits"] if r["tag"] != "scanner_ua" else 0
            if not inside and mode != "all" and through < need and not (mode == "attacks" and r["tag"] in ("rce", "sqli")):
                continue
            if r["tag"] in ("rce", "sqli"):
                rating = Rating("medium", f"{r['tag']} attempt")
            elif r["tag"] in ("path_traversal", "sensitive_file", "xss"):
                rating = Rating("low", f"{r['tag'].replace('_', ' ')} probe")
            else:
                rating = Rating("info", f"{r['tag'].replace('_', ' ')} - typical internet scanner traffic")
            rating.sticky = True
            if r["ok_hits"]:
                rating.up(f"{r['ok_hits']} of these requests got a SUCCESSFUL response ({self._web_ok_label()}) - "
                          "check whether it worked")
            elif rating.severity != "info":
                rating.why.append("every request failed (4xx/5xx)")
            if inside:
                rating.up("the attacker is INSIDE the network")
            elif r["src_ip"] and (fw := await self.crosslink.firewall_view(ip)):
                # the same address probes the rest of the network too: a targeted attacker, not a passing scanner.
                # Up to high: a 200 is no proof an exploit worked - critical is for what the firewall saw happen next
                # (proxy_callback, attack chains)
                why = "the OPNsense side flagged this address too (" + "; ".join(fw) + ")"
                rating.up(why) if rating.severity in ("info", "low", "medium") else rating.note(why)
            await raise_alert(
                "web_attack", rating, f"Web attack ({r['tag']}) from {ip} on "
                f"{'SWAG' if r['swag'] and not r['opnsense'] else 'nginx'}", f"web:{ip}:{r['tag']}", src_ip=r["src_ip"] and ip, events={"source": "nginx", "ip": r["src_ip"] and ip},
                count=r["hits"], description=f"{r['hits']} request(s) matching '{r['tag']}'. Samples: {list(r['samples'])[:5]}"
                + ("" if inside else "\n\nFrom the internet this alerts only when requests got through - "
                   "Settings › Data & detection › Web attacks / scanners from the internet."))
        await self._commit("web_attacks", current)

    async def web_scanner(self) -> None:
        rows = await db.pool().fetch(
            "SELECT src_ip, count(*) FILTER (WHERE action ~ '^http_4') AS hits, "
            "count(DISTINCT data->>'path') FILTER (WHERE action ~ '^http_4') AS paths, "
            # probes (attack / scanner paths) that got a successful answer: the scan found something
            f"count(DISTINCT data->>'path') FILTER (WHERE action ~ {self._web_ok_sql()} "
            "  AND jsonb_typeof(data->'tags') = 'array' AND data->'tags' ?| $1::text[]) AS found "
            "FROM events WHERE source = 'nginx' AND ts > now() - interval '10 minutes' AND src_ip IS NOT NULL "
            "GROUP BY src_ip HAVING count(*) FILTER (WHERE action ~ '^http_4') >= 50", self.WEB_REAL_TAGS)
        mode = getattr(self.settings, "web_internet_alerts", "through")
        need = max(1, int(getattr(self.settings, "web_through_min", 1) or 1))
        for r in rows:
            ip = str(r["src_ip"])
            inside = self.internal(ip)
            found = r["found"] or 0
            if inside:
                rating = Rating("medium", "web scanning from INSIDE the network")
            else:
                logged_in = (await evidence(ip, "web_scanner")).get("login_ok", 0) if mode != "all" else 0
                if mode != "all" and found < need and not logged_in:
                    continue  # it only got errors / blocks: background noise
                rating = Rating("low", "directory / vulnerability scanning from the internet")
                if found:
                    rating.up(f"{found} probed path(s) got a successful answer ({self._web_ok_label()}) - check them")
                elif mode == "all":
                    rating.why.append("it only got errors - background noise")
                if logged_in:
                    rating.up("and this address logged in successfully")
                if fw := await self.crosslink.firewall_view(ip):
                    rating.up("the OPNsense side flagged this address too (" + "; ".join(fw) + ")")
            await raise_alert("web_scanner", rating, f"Web scanning from {ip} ({r['hits']} 4xx responses)",
                              f"web_scan:{ip}", src_ip=ip, events={"source": "nginx", "ip": ip}, count=r["hits"], mode="max",
                              description=f"{ip} produced {r['hits']} client errors over {r['paths']} distinct paths in 10 minutes "
                                          "(directory brute forcing / vulnerability scanning)"
                                          + (f"; {found} probed path(s) answered successfully" if found else "") + ".")

    # -------------------------------------------------- 3rd party sources ---
    async def ids_alerts(self) -> None:
        """Suricata, set up like CrowdSec / Q-Feeds: a signature that fires (or a packet IPS mode drops) is
        no alert on its own. An internet address: one alert per address once it keeps at it (``IDS_INBOUND_MIN`` hits
        in 24h). A device inside: a priority-1 signature that got through, or a hit that repeats / other sources
        confirm."""
        last, current = await self._watermark("ids")
        rows = await db.pool().fetch(
            "SELECT src_ip, dst_ip, message, min(severity) AS sev, count(*) AS hits, max(data->>'classification') AS cls, "
            "min(ts) AS first, max(ts) AS last, "
            "bool_and(action IN ('drop', 'blocked', 'reject')) AS all_blocked "
            f"FROM events WHERE id > $1 AND id <= $2 AND {IDS_ALERT} AND {ids_wanted(3, 4)} "
            "GROUP BY src_ip, dst_ip, message", last, current, *self._ids_limits())
        inbound: set[str] = set()
        for r in rows:
            src = str(r["src_ip"]) if r["src_ip"] else None
            if not src:
                continue
            if self.internal(src):
                await self._ids_inside(src, r)
            else:
                inbound.add(src)  # judged per address below, over the last 24h
        for src in inbound:
            await self._ids_inbound(src)
        await self._commit("ids", current)

    def _ids_limits(self) -> tuple[int, list[str]]:
        # Settings › OPNsense: priority limit (prio 1/2/3 are stored as severity 2/3/4, unknown 5) and ignored SIDs
        return ({1: 2, 2: 3}.get(self.settings.ids_alert_priority, 7),
                [p.strip() for p in (self.settings.ids_ignore_sids or "").split(",") if p.strip()])

    async def _ids_inside(self, src: str, r: Any) -> None:
        dst = str(r["dst_ip"]) if r["dst_ip"] else None
        fingerprint = f"ids:{src}:{r['message']}"
        level = IDS_LEVELS.get(r["sev"], "low")
        if r["all_blocked"]:
            rating = Rating("low", f"Suricata ({level} signature) dropped it in IPS mode - working as intended", sticky=True)
        elif level in ("critical", "high"):
            rating = Rating("high", "Suricata priority-1 signature from a device inside, NOT dropped", sticky=True)
        else:
            rating = Rating("low", f"Suricata {level} signature, only logged - on its own usually policy / info traffic",
                            sticky=True)
        ev = await evidence(src, "ids")
        ev["ids"] = 0  # that is this alert
        corroborate(rating, ev, 2)
        hits, periods, sigs = await ids_history(src, r["message"], *self._ids_limits())
        if periods >= REPEAT_PERIODS or sigs >= REPEAT_TARGETS:
            why = (f"this signature fired in {periods} separate 10-minute periods" if periods >= REPEAT_PERIODS
                   else f"{sigs} different signatures fired for this device")
            rating.up(f"repeated: {why} in the last 24h ({hits} hit(s)) - check which program on the device does it")
        is_open = bool(await db.pool().fetchval(
            "SELECT 1 FROM alerts WHERE fingerprint = $1 AND status <> 'closed' "
            "AND last_seen > now() - interval '24 hours'", fingerprint))
        if rating.severity in ("info", "low") and not is_open:
            return  # one hit, nothing else points at the device: Suricata logged / dropped it, nothing to look into
        await raise_alert("ids", rating, f"Suricata: {r['message']}", fingerprint,
                          events={"source": "suricata", "ip": src, "q": r["message"][:80]}, src_ip=src, dst_ip=dst,
                          count=r["hits"], span=(r["first"], r["last"]), blocked=r["all_blocked"] and "Suricata dropped it",
                          description=f"Suricata signature '{r['message']}' ({r['cls'] or 'n/a'}) "
                                      f"{src} -> {dst}, {r['hits']} hit(s).")

    async def _ids_inbound(self, src: str) -> None:
        pool = db.pool()
        fingerprint = f"ids_in:{src}"
        limits = self._ids_limits()
        t = await pool.fetchrow(
            "SELECT count(*) n, bool_and(action IN ('drop', 'blocked', 'reject')) blocked, min(ts) f, max(ts) l "
            f"FROM events WHERE {IDS_ALERT} AND {ids_wanted(1, 2)} AND src_ip = $3::inet "
            "AND ts > now() - interval '24 hours'", *limits, src)
        is_open = bool(await pool.fetchval(
            "SELECT 1 FROM alerts WHERE fingerprint = $1 AND status <> 'closed' "
            "AND last_seen > now() - interval '24 hours'", fingerprint))
        if not t or (t["n"] < IDS_INBOUND_MIN and not is_open):
            return  # a few signatures from the internet: background noise every public IP gets
        sigs = await pool.fetch(
            f"SELECT message, count(*) n FROM events WHERE {IDS_ALERT} AND {ids_wanted(1, 2)} AND src_ip = $3::inet "
            "AND ts > now() - interval '24 hours' GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 5", *limits, src)
        top = "; ".join(f"{s['message']} ({s['n']}x)" for s in sigs)
        rating = Rating("info", "internet address probing you, every hit dropped by Suricata (IPS mode)") if t["blocked"] \
            else Rating("low", "internet address probing you, Suricata only logged it (IDS mode or not dropped)")
        await raise_alert("ids", rating, f"Suricata: {src} keeps triggering signatures ({t['n']} hits in 24h)", fingerprint,
                          src_ip=src, events={"source": "suricata", "ip": src}, count=t["n"], mode="max",
                          span=(t["f"], t["l"]), blocked=t["blocked"] and "Suricata dropped it",
                          description=f"{t['n']} Suricata signature hits from {src} in the last 24 hours. Most frequent: {top}.")

    async def crowdsec_alerts(self) -> None:
        last, current = await self._watermark("crowdsec")
        rows = await db.pool().fetch(
            "SELECT src_ip, coalesce(data->>'scenario', data->>'reason', 'unknown') AS scenario, count(*) AS hits, "
            "min(ts) AS first, max(ts) AS last, program IS NOT DISTINCT FROM 'crowdsec-lapi' AS docker "
            "FROM events WHERE id > $1 AND id <= $2 AND source = 'crowdsec' AND action IN ('alert', 'ban', 'captcha') "
            "GROUP BY 1, 2, 6", last, current)
        # each CrowdSec its own level (off = no alert for internet addresses): CrowdSec in Docker (SWAG) under
        # Settings › SWAG & CrowdSec, the OPNsense plugin under Settings › OPNsense
        lapi_level = getattr(self.settings, "crowdsec_lapi_alerts", "low")
        opn_level = getattr(self.settings, "crowdsec_opnsense_alerts", "low")
        for lvl, like, where in ((lapi_level, "crowdsec-lapi:%", "SWAG) alerts are switched off (Settings › SWAG & CrowdSec"),
                                 (opn_level, "crowdsec:%", "OPNsense) alerts are switched off (Settings › OPNsense")):
            if lvl == "off":  # switched off: the ones still open (from internet addresses) are closed as well
                open_fps = [r["fingerprint"] for r in await db.pool().fetch(
                    "SELECT fingerprint FROM alerts WHERE rule = 'crowdsec' AND fingerprint LIKE $1 "
                    "AND status <> 'closed' AND severity <> 'high'", like)]
                if open_fps:
                    await close_alerts("crowdsec", open_fps, f"CrowdSec ({where})")
        from .crowdsec_shared import is_shared
        shared = await is_shared(self.settings)  # one Local API for both: only its alerts are stored
        for r in rows:
            ip = str(r["src_ip"]) if r["src_ip"] else None
            internal = self.internal(ip) if ip else False
            level = lapi_level if r["docker"] else opn_level
            if not internal and level == "off":
                continue
            rating = Rating("high", "behaviour detected from INSIDE the network", sticky=True) if internal else \
                Rating(level, "CrowdSec detected it and handles it (ban / captcha) - working as intended", sticky=True)
            # which CrowdSec: the OPNsense plugin or CrowdSec in Docker next to SWAG - kept apart, each its own alert
            which, fp, evs = ((("SWAG + OPNsense" if shared else "SWAG"), f"crowdsec-lapi:{ip}:{r['scenario']}",
                               {"program": "crowdsec-lapi"}) if r["docker"] else
                              ("OPNsense", f"crowdsec:{ip}:{r['scenario']}", {"not_program": "crowdsec-lapi"}))
            await raise_alert("crowdsec", rating,
                              f"CrowdSec ({which}): {r['scenario']} from {ip}{' (INTERNAL)' if internal else ''}",
                              fp, src_ip=ip, events={"source": "crowdsec", "ip": ip, **evs}, count=r["hits"],
                              span=(r["first"], r["last"]),
                              description=f"CrowdSec on {which} detected behaviour '{r['scenario']}' from {ip}.")
        await self._commit("crowdsec", current)

    async def fail2ban_bans(self) -> None:
        """fail2ban (SWAG) banned an address. From the internet that is fail2ban doing its job: one alert per address
        and jail at the level of Settings › SWAG & CrowdSec (default low, or off). An address inside the network is
        always high - something in your own network attacks a service. Honeypot jails go to honeypot_hits."""
        last, current = await self._watermark("fail2ban")
        rows = await db.pool().fetch(
            "SELECT src_ip, coalesce(data->>'jail', '?') AS jail, count(*) FILTER (WHERE action = 'ban') AS bans, "
            "count(*) AS hits, min(ts) AS first, max(ts) AS last FROM events WHERE id > $1 AND id <= $2 "
            "AND source = 'fail2ban' AND action IN ('ban', 'found') AND src_ip IS NOT NULL "
            "AND coalesce(data->>'honeypot', '') <> 'true' GROUP BY 1, 2 HAVING count(*) FILTER (WHERE action = 'ban') > 0",
            last, current)
        level = getattr(self.settings, "swag_fail2ban_alerts", "low")
        for r in rows:
            ip = str(r["src_ip"])
            internal = self.internal(ip)
            if internal:
                rating = Rating("high", "an address INSIDE the network was banned - a device of yours attacks a service",
                                sticky=True)
            elif level == "off":
                continue
            else:
                rating = Rating(level, "fail2ban banned it - working as intended", sticky=True)
            await raise_alert("fail2ban", rating, f"fail2ban banned {ip} ({r['jail']}){' (INTERNAL)' if internal else ''}",
                              f"fail2ban:{ip}:{r['jail']}", src_ip=ip, events={"source": "fail2ban", "ip": ip},
                              count=r["bans"], span=(r["first"], r["last"]), blocked="fail2ban banned it",
                              description=f"fail2ban's jail '{r['jail']}' banned {ip} ({r['bans']} ban(s), "
                                          f"{r['hits'] - r['bans']} matching log line(s) in this batch).")
        await self._commit("fail2ban", current)

    async def honeypot_hits(self) -> None:
        """A trap (Settings › SWAG & CrowdSec › Honeypot) was touched. Nobody legitimate goes there: from inside the
        network that is high (a compromised device or someone looking around), from the internet the set level."""
        last, current = await self._watermark("honeypot")
        rows = await db.pool().fetch(
            "SELECT src_ip, count(*) AS hits, array_agg(DISTINCT coalesce(data->>'path', 'jail ' || (data->>'jail'), left(message, 120))) AS what, "
            "max(data->>'user_agent') AS ua, min(ts) AS first, max(ts) AS last FROM events "
            "WHERE id > $1 AND id <= $2 AND source IN ('nginx', 'fail2ban') AND data->>'honeypot' = 'true' "
            "AND src_ip IS NOT NULL AND (source = 'nginx' OR action IN ('found', 'ban')) GROUP BY 1", last, current)
        level = getattr(self.settings, "swag_honeypot_internet", "low")
        for r in rows:
            ip = str(r["src_ip"])
            internal = self.internal(ip)
            if internal:
                rating = Rating("high", "a device INSIDE the network touched a honeypot", sticky=True)
            elif level == "off":
                continue
            else:
                rating = Rating(level, "an internet address touched a honeypot (scanners do)", sticky=True)
            what = [w for w in r["what"] or [] if w][:10]
            await raise_alert("honeypot", rating, f"Honeypot touched by {ip}{' (INTERNAL)' if internal else ''}",
                              f"honeypot:{ip}", src_ip=ip, events={"source": "nginx,fail2ban", "ip": ip, "d_honeypot": "true"},
                              count=r["hits"], span=(r["first"], r["last"]),
                              description=f"{ip} hit the honeypot {r['hits']} time(s): {', '.join(what)}"
                                          + (f". User agent: {r['ua']}" if r["ua"] else "") + ".")
        await self._commit("honeypot", current)

    # ---------------------------------- SWAG / CrowdSec (Docker) x OPNsense / Unraid: crosslink.py ---
    async def proxy_callbacks(self) -> None:
        last, current = await self._watermark("proxy_callback")
        await self.crosslink.callbacks(last, current)
        await self._commit("proxy_callback", current)

    async def ban_bypass(self) -> None:
        last, current = await self._watermark("ban_bypass")
        await self.crosslink.ban_bypass(last, current)
        await self._commit("ban_bypass", current)

    async def web_container_trouble(self) -> None:
        if self._due("web_container_trouble", 120):
            await self.crosslink.container_trouble()

    async def qfeeds_hits(self) -> None:
        last, current = await self._watermark("qfeeds")
        rows = await db.pool().fetch(
            "SELECT src_ip, dst_ip, dst_port, count(*) AS hits, min(ts) AS first, max(ts) AS last FROM events "
            f"WHERE id > $1 AND id <= $2 AND {QFEEDS} "
            "GROUP BY 1, 2, 3", last, current)
        inbound: dict[str, int] = defaultdict(int)
        spans: dict[str, tuple[Any, Any]] = {}
        for r in rows:
            src, dst = (str(r["src_ip"]) if r["src_ip"] else None), (str(r["dst_ip"]) if r["dst_ip"] else None)
            if src and self.internal(src):
                # blocked: Q-Feeds did its job - only repeated attempts or other signs make the device suspicious
                rating = Rating("low", "a device inside contacted a known malicious address, blocked by Q-Feeds - "
                                       "working as intended", sticky=True)
                ev = await evidence(src, "threat_intel_outbound")
                ev["qfeeds"] = 0  # that is this alert
                corroborate(rating, ev, 2)
                repeated(rating, *await blocked_threat_history(src))
                await raise_alert(
                    "threat_intel_outbound", rating, f"Internal host {src} contacted threat-intel listed IP {dst}",
                    f"qf_out:{src}:{dst}", src_ip=src, events={"source": "firewall,qfeeds", "d_blocklist": QFEEDS_NAME, "ip": src}, dst_ip=dst, count=r["hits"],
                    span=(r["first"], r["last"]), blocked="Q-Feeds blocked it",
                    description=f"Q-Feeds blocked traffic from internal {src} to known malicious {dst}:{r['dst_port']}. "
                                "A single attempt is usually a web page or ad; repeated attempts or other alerts for "
                                "this device point to malware (C2 beacon) - then investigate it.")
            elif src:
                inbound[src] += r["hits"]
                f, t = spans.get(src, (r["first"], r["last"]))
                spans[src] = (min(f, r["first"]), max(t, r["last"]))
        for src, hits in inbound.items():
            if hits >= 20:
                await raise_alert("threat_intel_inbound", Rating("info", "known-bad internet address probing you, already "
                                                                         "blocked by Q-Feeds", sticky=True),
                                  f"Threat-intel listed IP {src} is probing you",
                                  f"qf_in:{src}", src_ip=src, events={"source": "firewall,qfeeds", "d_blocklist": QFEEDS_NAME, "ip": src}, count=hits,
                                  span=spans.get(src), blocked="Q-Feeds blocked it", description=f"{hits} connection attempts from {src} (Q-Feeds listed) were blocked.")
        await self._commit("qfeeds", current)

    # --------------------------------------------------------- DNS rules ---
    async def dns_anomalies(self) -> None:
        rows = await db.pool().fetch(
            "SELECT src_ip, domain, action, data->>'rcode' AS rcode, coalesce(data->>'blocklist', '') || ' ' || coalesce(data->>'category', '') AS bl "
            "FROM events WHERE source = 'unbound' AND ts > now() - interval '10 minutes' AND domain IS NOT NULL LIMIT 200000")
        per_client_sub: dict[tuple[str, str], set[str]] = defaultdict(set)
        dga: dict[str, set[str]] = defaultdict(set)
        nx: Counter = Counter()
        nx_domains: dict[str, Counter] = defaultdict(Counter)
        bad_block: dict[str, set[str]] = defaultdict(set)
        ignore = ignore_list(self.settings.dns_ignore_domains)  # Settings › Data & detection
        for r in rows:
            client = str(r["src_ip"]) if r["src_ip"] else "?"
            domain = r["domain"]
            if ignore and ignored_domain(domain, ignore):
                continue
            reg = registered_domain(domain)
            sub = domain[: -len(reg)].rstrip(".") if domain.endswith(reg) else ""
            if sub:
                per_client_sub[(client, reg)].add(sub)
            if dga_like(domain):
                dga[client].add(domain)
            if (r["rcode"] or "").upper() == "NXDOMAIN" or r["action"] == "nxdomain":
                nx[client] += 1
                nx_domains[client][domain] += 1
            if r["action"] in ("block", "drop") and any(w in (r["bl"] or "").lower() for w in ("malware", "phish", "threat", "crypto", "ransom", "botnet", "c2", "abuse", "qfeed", "q-feed")):
                bad_block[client].add(domain)
        no_client = ("The DNS log lines carry no client IP, so the device can't be named. Unbound query logging via "
                     "Reporting › Settings › Unbound DNS statistics (API) or Services › Unbound DNS › Advanced › "
                     "Log queries (syslog) includes it.")

        async def name(client: str) -> tuple[str | None, str]:
            ip = client if client != "?" else None
            return ip, who(ip, await device_info(ip))

        for (client, reg), subs in per_client_sub.items():
            long_subs = [s for s in subs if len(s) > 30]
            if len(subs) >= 150 and len(long_subs) >= 50:
                ip, label = await name(client)
                rating = corroborate(Rating("high", "data hidden in DNS names (tunneling / exfiltration) - few legitimate apps do this"),
                                     await evidence(ip, "dns_tunnel"), 1)
                await raise_alert("dns_tunnel", rating, f"Possible DNS tunneling: {label} → *.{reg} ({len(subs)} unique subdomains)",
                                  f"dns_tunnel:{client}:{reg}", src_ip=ip, count=len(subs), mode="max",
                                  events={"source": "unbound", "ip": ip, "q": reg},
                                  description=f"{label} queried {len(subs)} unique subdomains of {reg} in 10 minutes, "
                                              f"{len(long_subs)} longer than 30 chars. Samples: {', '.join(long_subs[:5])}"
                                              + ("" if ip else f" {no_client}"))
        for client, domains in dga.items():
            if len(domains) >= 8:
                ip, label = await name(client)
                rating = corroborate(Rating("medium", "random-looking domain names are typical for malware (DGA), but CDNs "
                                                      "and some apps produce them too"), await evidence(ip, "dns_dga"), 1)
                await raise_alert("dns_dga", rating, f"Possible DGA/malware DNS from {label} ({len(domains)} random-looking domains)",
                                  f"dns_dga:{client}", src_ip=ip, count=len(domains), mode="max",
                                  events={"source": "unbound", "ip": ip},
                                  description=f"High-entropy domain names queried by {label}: {', '.join(sorted(domains)[:10])}"
                                              + ("" if ip else f" {no_client}") + " A known service with random names? Add it "
                                              "under Settings › Data & detection › DNS: domains to ignore.")
        for client, n in nx.items():
            if n >= 150:
                ip, label = await name(client)
                top = ", ".join(f"{d} ({c}×)" for d, c in nx_domains[client].most_common(8))
                rating = corroborate(Rating("low", "lots of failing lookups - usually a misconfigured device or a removed "
                                                   "service, sometimes DGA malware"), await evidence(ip, "dns_nxdomain"))
                await raise_alert("dns_nxdomain", rating, f"{label} produced {n} NXDOMAIN answers in 10 minutes",
                                  f"dns_nx:{client}", src_ip=ip, count=n, mode="max",
                                  events={"source": "unbound", "ip": ip, "d_rcode": "NXDOMAIN"},
                                  data={"top_domains": nx_domains[client].most_common(25)},
                                  description=f"Most looked-up non-existent names: {top}. Many failing lookups are typical for "
                                              f"DGA malware, a misconfigured device or a removed service." + ("" if ip else f" {no_client}"))
        for client, domains in bad_block.items():
            ip, label = await name(client)
            rating = Rating("high", f"{len(domains)} different malicious domains looked up - the device may be infected") \
                if len(domains) >= 3 else Rating("medium", "a malicious domain was looked up (blocked) - can be a single bad "
                                                           "link or ad, or malware")
            corroborate(rating, await evidence(ip, "dns_malicious_blocked"), 1)
            await raise_alert("dns_malicious_blocked", rating, f"{label} tried to resolve {len(domains)} malicious domain(s)",
                              f"dns_bad:{client}", src_ip=ip, count=len(domains), mode="max", blocked="the lookups were blocked",
                              events={"source": "unbound", "ip": ip, "action": "block,drop"},
                              description=f"Blocked by a security blocklist: {', '.join(sorted(domains)[:15])}"
                                          + ("" if ip else f" {no_client}"))

    # ------------------------------------------------------ system rules ---
    # ------------------------------------------------- correlation rules ---
    # Ideas from network threat hunting (RITA / Zeek beacon scoring, Sigma password-spray rules, MITRE ATT&CK
    # T1110.003 password spraying, T1071.004 DNS C2, T1021 remote services, T1048 exfiltration, T1572 DNS bypass).
    def _due(self, name: str, seconds: int) -> bool:
        """Expensive rules run less often than the detection interval."""
        now = time.monotonic()
        last = self._ran.get(name)
        if last is not None and now - last < seconds:
            return False
        self._ran[name] = now
        return True

    # behaviour & ML, threat intel and traps live in behavior.py / intel.py
    async def behavior_profiles(self) -> None:
        if self._due("profiles", 120):
            await self.behavior.update_profiles()

    async def behavior_hourly(self) -> None:
        if self._due("hourly", 300):
            await self.behavior.hourly()

    async def behavior_cleanup(self) -> None:
        if self._due("behavior_cleanup", 86400):
            await self.behavior.cleanup()

    async def risk_scores(self) -> None:
        await self.behavior.risk()
        if self._due("feedback", 600):
            await self.behavior.feedback()

    async def threat_intel(self) -> None:
        await self.intel.match(self.internal, self._watermark, self._commit)

    async def canary(self) -> None:
        await self.intel.canary(self.internal, self._watermark, self._commit)

    async def arp_spoofing(self) -> None:
        await self.intel.arp(self.internal)

    async def young_domains(self) -> None:
        if self._due("rdap", 60):
            await self.intel.rdap(self.internal)

    async def password_spray(self) -> None:
        """One address trying MANY different usernames: a list-based attack, not a forgotten password."""
        rows = await db.pool().fetch(
            "SELECT src_ip, count(DISTINCT username) AS users, count(*) AS hits, "
            "(array_agg(DISTINCT username))[1:15] AS names, array_agg(DISTINCT coalesce(host, source)) AS targets "
            "FROM events WHERE action = 'login_failed' AND ts > now() - interval '1 hour' AND src_ip IS NOT NULL "
            "AND username IS NOT NULL AND username <> '' GROUP BY src_ip HAVING count(DISTINCT username) >= 5")
        for r in rows:
            ip = str(r["src_ip"])
            if self.internal(ip):
                rating = corroborate(Rating("high", "a device INSIDE the network tries many accounts - malware or an "
                                                    "intruder looking for a weak password"), await evidence(ip, "password_spray"), 1)
            else:
                rating = Rating("medium", "many usernames from one internet address - an automated attack with a "
                                          "username list; nothing got in unless a login alert follows")
            await raise_alert(
                "password_spray", rating, f"Password spraying from {ip}: {r['users']} usernames tried",
                f"spray:{ip}", src_ip=ip, events={"ip": ip, "action": "login_failed"}, count=r["hits"], mode="max",
                description=f"{r['hits']} failed logins for {r['users']} different usernames in 1 hour against "
                            f"{', '.join(sorted(r['targets'] or []))}. Usernames: {', '.join(r['names'] or [])}.")

    async def distributed_brute_force(self) -> None:
        """One username attacked from MANY addresses (botnet): every single address stays under the brute force limit."""
        rows = await db.pool().fetch(
            "SELECT username, count(DISTINCT src_ip) AS ips, count(*) AS hits, (array_agg(DISTINCT host(src_ip)))[1:10] AS sample, "
            "array_agg(DISTINCT src_ip) AS all_ips FROM events WHERE action = 'login_failed' AND ts > now() - interval '1 hour' "
            "AND src_ip IS NOT NULL AND username IS NOT NULL AND username <> '' GROUP BY username HAVING count(DISTINCT src_ip) >= 10")
        for r in rows:
            ok = await db.pool().fetchrow(
                "SELECT host(src_ip) ip, coalesce(host, source) target FROM events WHERE action = 'login_success' "
                "AND username = $1 AND src_ip = ANY($2::inet[]) AND ts > now() - interval '1 hour' LIMIT 1",
                r["username"], r["all_ips"])
            if ok:
                rating = Rating("critical", f"one of the attacking addresses ({ok['ip']}) then LOGGED IN as this user "
                                            f"on {ok['target']}", sticky=True)
            else:
                rating = Rating("medium", "a coordinated attack on one account from many addresses (botnet) - no "
                                          "successful login from them")
            await raise_alert(
                "distributed_brute_force", rating,
                f"Distributed brute force on user '{r['username']}' from {r['ips']} addresses",
                f"dist_bf:{r['username']}", src_ip=ok["ip"] if ok else None,
                events={"action": "login_failed", "user": r["username"]}, count=r["hits"], mode="max",
                description=f"{r['hits']} failed logins for '{r['username']}' from {r['ips']} different addresses in 1 hour "
                            f"(e.g. {', '.join(r['sample'] or [])}). Use a long unique password / key, MFA, and don't "
                            "expose the login to the internet.")

    async def login_location(self) -> None:
        """A successful login from a country never seen for that user, or from two countries too fast to travel."""
        last, current = await self._watermark("login_geo")
        rows = await db.pool().fetch(
            "SELECT id, ts, src_ip, username, source, host, program, src_country FROM events WHERE id > $1 AND id <= $2 "
            "AND action = 'login_success' AND src_ip IS NOT NULL AND username IS NOT NULL AND src_country IS NOT NULL",
            last, current)
        for r in rows:
            ip = str(r["src_ip"])
            if self.internal(ip):
                continue
            prev = await db.pool().fetch(
                "SELECT src_country, max(ts) AS last FROM events WHERE action = 'login_success' AND username = $1 "
                "AND src_country IS NOT NULL AND id < $2 AND ts > now() - interval '90 days' GROUP BY 1",
                r["username"], r["id"])
            if not prev:
                continue  # first login we know of: nothing to compare with
            countries = {p["src_country"]: p["last"] for p in prev}
            if r["src_country"] in countries:
                continue
            target = login_target(r["source"], r["host"], [r["program"]])
            recent = [(c, t) for c, t in countries.items() if t and (r["ts"] - t).total_seconds() < 2 * 3600]
            if recent:
                c, t = max(recent, key=lambda x: x[1])
                rating = Rating("high", f"logged in from {c} {int((r['ts'] - t).total_seconds() // 60)} min earlier - "
                                        "too fast to travel (stolen password, or a VPN / proxy)", sticky=True)
                title = f"Impossible travel: '{r['username']}' logged in from {c} and {r['src_country']}"
            else:
                rating = Rating("medium", f"this user only logged in from {', '.join(sorted(countries))} before",
                                sticky=True)
                title = f"Login to {target} for '{r['username']}' from a new country: {r['src_country']}"
            await raise_alert(
                "login_new_location", corroborate(rating, await evidence(ip, "login_new_location"), 1), title,
                f"geo:{r['username']}:{r['src_country']}", src_ip=ip, events={"ip": ip, "action": "login_success"},
                description=f"Successful login to {target} as '{r['username']}' from {ip} ({r['src_country']}). "
                            "If that wasn't you: change the password, end the sessions and check what was done.")
        await self._commit("login_geo", current)

    async def dns_bypass(self) -> None:
        """Devices that talk to DNS servers on the internet directly, past your own resolver and its blocklists."""
        from .intel import dns_redirects  # local import: intel imports this module
        last, current = await self._watermark("dns_bypass")
        rows = await db.pool().fetch(
            "SELECT src_ip, dst_port, count(*) AS hits, (array_agg(DISTINCT host(dst_ip)))[1:8] AS dsts, "
            "bool_or(source = 'firewall' AND direction = 'out') AS left_wan FROM events "
            "WHERE id > $1 AND id <= $2 AND source = 'firewall' AND dst_port IN (53, 853) "
            f"AND {ALLOWED_ROW} AND src_ip IS NOT NULL AND dst_ip IS NOT NULL "
            "GROUP BY src_ip, dst_port", last, current)
        # A NAT port forward that sends port 53 to Unbound catches these queries, but the firewall's pass log still
        # shows the original destination (8.8.8.8). Only a pass OUT
        # (on the way to the internet, after NAT) proves the query really left. Known redirect: the configured port
        # forwards (OPNsense API) or the redirect's own log lines ('rdr', NAT rule with logging on).
        redirects = dns_redirects(await db.get_snapshot("nat_rules"))
        rdr_seen = {str(x["src_ip"]) for x in await db.pool().fetch(
            "SELECT DISTINCT src_ip FROM events WHERE source = 'firewall' AND action = 'rdr' AND dst_port = 53 "
            "AND src_ip IS NOT NULL AND ts > now() - interval '1 hour'")} if rows else set()
        for r in rows:
            src = str(r["src_ip"])
            dsts = [d for d in r["dsts"] or [] if not self.internal(d)]
            if not self.internal(src) or not dsts:
                continue
            if r["dst_port"] == 53 and (redirects or src in rdr_seen) and not r["left_wan"]:
                continue  # caught by the DNS redirect: answered by your own resolver
            kind = "DNS-over-TLS (853)" if r["dst_port"] == 853 else "plain DNS (53)"
            rating = corroborate(Rating("low", "bypasses your DNS server and its blocklists - common for Chromecast / "
                                               "some IoT with hard-coded DNS, but also used by malware to avoid "
                                               "filtering", sticky=True), await evidence(src, "dns_bypass"))
            if r["dst_port"] == 53 and redirects:
                fix = (f"The firewall logged it leaving towards the internet although a DNS redirect exists "
                       f"({redirects[0]}): check that the redirect's interface / source covers {src}.")
            elif r["dst_port"] == 53:
                fix = ("To force all devices through it: OPNsense › Firewall › NAT › Port Forward: redirect LAN TCP/UDP "
                       "53 to 127.0.0.1 (Unbound). Already have that redirect? Then give Looking Glass's API user the "
                       "'Firewall: NAT: Port Forward' privilege (or tick 'Log' on the NAT rule) so it knows.")
            else:
                fix = "DNS-over-TLS can't be redirected: block it with a LAN rule for TCP 853 to the internet."
            await raise_alert(
                "dns_bypass", rating, f"{src} uses external DNS servers directly ({kind})", f"dns_bypass:{src}:{r['dst_port']}",
                src_ip=src, events={"ip": src, "port": r["dst_port"]}, count=r["hits"],
                description=f"{src} sent {kind} queries to {', '.join(dsts)} instead of your own resolver. {fix}")
        await self._commit("dns_bypass", current)

    async def beaconing(self) -> None:
        """Malware 'phones home' at a fixed rhythm. Regular intervals to a rarely used domain / address over hours are
        a classic command-and-control sign (RITA-style beacon scoring)."""
        if not self._due("beaconing", 900):
            return
        ignore = ignore_list(self.settings.dns_ignore_domains)
        queries = {
            "dns": ("SELECT src_ip, domain AS dst, ts FROM events WHERE source = 'unbound' AND ts > now() - interval '6 hours' "
                    "AND src_ip IS NOT NULL AND domain IS NOT NULL",
                    "SELECT domain AS dst FROM events WHERE source = 'unbound' AND ts > now() - interval '7 days' "
                    "AND domain = ANY($1::text[]) GROUP BY domain HAVING count(DISTINCT src_ip) > 2"),
            "conn": ("SELECT src_ip, host(dst_ip) AS dst, ts FROM events WHERE source = 'firewall' "
                     # every attempt counts, blocked ones too: malware keeps retrying at its rhythm
                     "AND action IN ('pass', 'block', 'drop') AND ts > now() - interval '6 hours' "
                     "AND src_ip IS NOT NULL "
                     "AND dst_ip IS NOT NULL",
                     "SELECT host(dst_ip) AS dst FROM events WHERE source = 'firewall' "
                     "AND ts > now() - interval '7 days' AND host(dst_ip) = ANY($1::text[]) GROUP BY dst_ip "
                     "HAVING count(DISTINCT src_ip) > 2"),
        }
        for kind, (base, popular) in queries.items():
            # Robust rhythm test: an interval is regular when it lies within 10 % of the typical (median) one; it is
            # beaconing when at least 30 are regular and they are most of them (>= 80 %) or form an unbroken run of 30
            # (an hour of check-ins at 2 minutes). Requiring ALL intervals of the 6-hour window to be regular let a few
            # odd ones - a program starting up, a missed beat - block the alert until they aged out of the window:
            # hours after the beaconing began, often after it had stopped. Contacts within 10 s of the previous one
            # (A + AAAA lookups, retries) are one contact.
            rows = await db.pool().fetch(
                f"WITH t AS (SELECT DISTINCT src_ip, dst, date_trunc('second', ts) AS ts FROM ({base} LIMIT 2000000) x), "
                "p AS (SELECT src_ip, dst, ts, ts - lag(ts) OVER (PARTITION BY src_ip, dst ORDER BY ts) AS prev FROM t), "
                "c AS (SELECT src_ip, dst, ts FROM p WHERE prev IS NULL OR prev > interval '10 seconds'), "
                "d AS (SELECT src_ip, dst, ts, extract(epoch FROM ts - lag(ts) OVER (PARTITION BY src_ip, dst ORDER BY ts)) AS gap FROM c), "
                "m AS (SELECT src_ip, dst, count(gap) AS gaps, percentile_cont(0.5) WITHIN GROUP (ORDER BY gap) AS med, "
                "min(ts) AS first, max(ts) AS last FROM d GROUP BY src_ip, dst "
                "HAVING count(gap) >= 30 AND percentile_cont(0.5) WITHIN GROUP (ORDER BY gap) BETWEEN 60 AND 3600), "
                "f AS (SELECT d.src_ip, d.dst, d.ts, d.gap, abs(d.gap - m.med) <= 0.1 * m.med AS reg "
                "FROM d JOIN m ON d.src_ip = m.src_ip AND d.dst = m.dst WHERE d.gap IS NOT NULL), "
                # runs of regular intervals: each odd one starts a new group
                "g AS (SELECT src_ip, dst, reg, count(*) FILTER (WHERE NOT reg) OVER (PARTITION BY src_ip, dst ORDER BY ts) AS grp FROM f), "
                "r AS (SELECT src_ip, dst, max(len) AS run FROM (SELECT src_ip, dst, count(*) AS len FROM g WHERE reg "
                "GROUP BY src_ip, dst, grp) x GROUP BY src_ip, dst), "
                "s AS (SELECT src_ip, dst, count(*) FILTER (WHERE reg) AS regular, avg(gap) FILTER (WHERE reg) AS mean, "
                "stddev_pop(gap) FILTER (WHERE reg) AS sd FROM f GROUP BY src_ip, dst) "
                "SELECT m.src_ip, m.dst, m.gaps + 1 AS n, s.regular, m.gaps, s.mean, s.sd, m.first, m.last "
                "FROM m JOIN s ON s.src_ip = m.src_ip AND s.dst = m.dst JOIN r ON r.src_ip = m.src_ip AND r.dst = m.dst "
                "WHERE s.regular >= 30 AND (s.regular >= 0.8 * m.gaps OR r.run >= 30) LIMIT 200")
            rows = [r for r in rows if self.internal(str(r["src_ip"]))
                    and (kind == "conn" and not self.internal(r["dst"]) or kind == "dns" and not ignored_domain(r["dst"], ignore))]
            if not rows:
                continue
            common = {p["dst"] for p in await db.pool().fetch(popular, list({r["dst"] for r in rows}))}
            if kind == "dns":
                # a host name only one or two devices use, of a site many devices use (accounts.youtube.com: a browser
                # keeping a Google sign-in fresh) is that site's service, not a hidden C2 domain
                sites = {registered_domain(r["dst"]) for r in rows if r["dst"] not in common}
                busy = {s for s in sites if s and await db.pool().fetchval(
                    "SELECT count(DISTINCT src_ip) FROM events WHERE source = 'unbound' AND ts > now() - interval '24 hours' "
                    "AND (domain = $1 OR domain LIKE $2)", s, "%." + s.replace("%", "").replace("_", "\\_")) > 2}
                common |= {r["dst"] for r in rows if registered_domain(r["dst"]) in busy}
            # a small group of devices checking in with the same destination at the same rhythm (coordination.py)
            try:
                await self.coordination.beacons(kind, rows)
            except Exception:  # noqa: BLE001
                log.exception("coordinated beaconing failed")
            for r in rows:
                if r["dst"] in common:
                    continue  # several devices talk to it: a normal service (updates, time, cloud)
                src = str(r["src_ip"])
                # the rhythm has stopped (no contact for 3 beats, at least 30 min): the 6-hour window still holds it,
                # but an alert raised for it already says so - re-matching would only move its "last re-checked" time
                # hours past the activity. Not raised yet (Looking Glass was down, logs arrived late): raise it now.
                if (datetime.now(timezone.utc) - r["last"]).total_seconds() > max(3 * r["mean"], 1800) and \
                        await db.pool().fetchval("SELECT 1 FROM alerts WHERE fingerprint = $1 "
                                                 "AND last_seen > now() - interval '24 hours'", f"beacon:{src}:{r['dst']}"):
                    continue
                every = f"{round(r['mean'] / 60)} min" if r["mean"] >= 90 else f"{round(r['mean'])} s"
                odd = r["gaps"] - r["regular"]
                rating = corroborate(Rating("low", f"contacted at a near-constant rhythm (every {every}, ±{round(r['sd'])} s"
                                                   + (f"; {r['regular']} of {r['gaps']} intervals" if odd else "") + ") "
                                                   "and no other device uses it - typical for malware check-ins, also for "
                                                   "some IoT clouds and update checkers"), await evidence(src, "beaconing"))
                if kind == "dns":
                    seen = await db.pool().fetchval("SELECT first_seen FROM seen_domains WHERE domain = $1",
                                                    registered_domain(r["dst"]))
                    if seen and (time.time() - seen.timestamp()) < 3 * 86400 and await db.kv_get("nod:since") and \
                            time.time() - await db.kv_get("nod:since") > 3 * 86400:
                        rating.up("and the domain was first seen on your network less than 3 days ago")
                what = r["dst"] if kind == "dns" else f"address {r['dst']}"
                how = ""
                if kind == "conn":
                    v = await db.pool().fetchrow(
                        f"SELECT {ALLOWED_AGG} passed, {FW_BLOCKED_AGG} fw_blocked, {FW_RULE_AGG} fw_rule FROM events "
                        "WHERE src_ip = $1::inet AND dst_ip = $2::inet AND ts > now() - interval '6 hours' "
                        "AND source = 'firewall'", src, r["dst"])
                    how = verdict(v["passed"], v["fw_blocked"], v["fw_rule"])
                    if was_blocked(v["passed"], v["fw_blocked"]):
                        rating.note(f"{how} - the firewall stops it, but the device keeps trying (malware retries like this)")
                await raise_alert(
                    "beaconing", rating, f"Possible beaconing: {src} → {what} every {every}", f"beacon:{src}:{r['dst']}",
                    src_ip=src, dst_ip=r["dst"] if kind == "conn" else None, count=r["n"], mode="max",
                    # the rhythm spans 6 hours: without it the ports (and port filters) of an alert first raised after
                    # the flow ended - a voice call that just stopped - would only see the last 15 minutes, i.e. nothing
                    span=(r["first"], r["last"]),
                    blocked=kind == "conn" and was_blocked(v["passed"], v["fw_blocked"]) and "every attempt was blocked",
                    # an address: only the traffic to it, so the alert's ports (and port filters) are those of this flow
                    events={"ip": src, "q": r["dst"]} if kind == "dns" else {"src": src, "dst": r["dst"]},
                    description=f"{src} contacted {what} {r['n']} times in 6 hours at very regular intervals (every {every})"
                                + (f"; {how}" if how else "") + ". "
                                "Check which program on the device does this; if it is a known service, "
                                + ("add it to Settings › Data & detection › DNS: domains to ignore or mute it."
                                   if kind == "dns" else
                                   "mute it in Alerts › Filters (rule Beaconing, this device's IP and the "
                                   "destination ports, e.g. 19294-19344 for Discord voice). A long UDP session (voice, "
                                   "game) also looks regular: the firewall logs an open flow about every 60 s."))

    async def lateral_movement(self) -> None:
        """One device reaching admin / file-sharing services on many other internal devices: how ransomware and worms
        spread (and what management or backup tools do on purpose)."""
        rows = await db.pool().fetch(
            "SELECT src_ip, array_agg(DISTINCT host(dst_ip)) AS dsts, count(*) AS hits, array_agg(DISTINCT dst_port) AS ports, "
            f"count(*) FILTER (WHERE {ALLOWED_ROW}) AS passed FROM events "
            "WHERE source = 'firewall' AND ts > now() - interval '15 minutes' AND dst_port = ANY($1::int[]) "
            "AND src_ip IS NOT NULL AND dst_ip IS NOT NULL AND src_ip <> dst_ip GROUP BY src_ip HAVING count(DISTINCT dst_ip) >= 5",
            list(LATERAL_PORTS))
        for r in rows:
            src = str(r["src_ip"])
            if not self.internal(src):
                continue
            internal_dsts = sum(1 for d in r["dsts"] if self.internal(d))
            if internal_dsts < 5:
                continue
            services = ", ".join(sorted({LATERAL_PORTS[p] for p in r["ports"] if p in LATERAL_PORTS}))
            rating = Rating("medium", "one device opening admin / file-sharing services on many internal devices - "
                                      "how ransomware and worms spread; also normal for backup or management tools")
            if r["passed"]:
                rating.up("some connections were ALLOWED")
            corroborate(rating, await evidence(src, "lateral_movement"), 1)
            await raise_alert(
                "lateral_movement", rating, f"Possible lateral movement: {src} → {internal_dsts} internal hosts ({services})",
                f"lateral:{src}", src_ip=src, events={"ip": src}, count=r["hits"], mode="max",
                blocked=not r["passed"] and "every connection was blocked",
                description=f"{src} contacted {services} on {internal_dsts} internal hosts within 15 minutes "
                            f"({r['passed']} allowed). Is this a backup / management tool? Otherwise isolate the device.")


    # ------------------------------------------- newer techniques (2025-2026) ---
    async def slow_scan(self) -> None:
        """A scan spread over hours stays under the port scan / host sweep limits (15 ports or 10 hosts in 10 minutes):
        what a patient intruder or a bot that hides does. Counted over 24 hours, inside the network only."""
        need = int(getattr(self.settings, "slow_scan_targets", 40) or 0)
        if not need or not self._due("slow_scan", 900):
            return
        from .behavior import internal_cidrs
        rows = await db.pool().fetch(
            "SELECT host(src_ip) ip, count(DISTINCT (dst_ip, dst_port)) targets, count(DISTINCT dst_ip) hosts, "
            "count(DISTINCT dst_port) ports, count(*) hits, min(ts) first, max(ts) last, "
            "count(DISTINCT date_trunc('hour', ts)) hours, "
            "(array_agg(DISTINCT dst_port ORDER BY dst_port))[1:30] port_list FROM events "
            f"WHERE source = 'firewall' AND action = 'block' AND ts > now() - interval '24 hours' AND {FW_PROBE} "
            "AND src_ip <<= ANY($1::cidr[]) AND dst_ip <<= ANY($1::cidr[]) AND src_ip <> dst_ip AND dst_port IS NOT NULL "
            # broadcast / discovery chatter (NetBIOS, SSDP, mDNS, DHCP) is no scan
            "AND dst_port NOT IN (67, 68, 137, 138, 1900, 5353, 5355) AND host(dst_ip) !~ '[.]255$' "
            "GROUP BY 1 HAVING count(DISTINCT (dst_ip, dst_port)) >= $2 AND count(DISTINCT date_trunc('hour', ts)) >= 3",
            internal_cidrs(self.settings), need)
        for r in rows:
            ip = r["ip"]
            if r["hosts"] < 3 and r["ports"] < 25:
                continue  # one or two hosts on a handful of ports: a device retrying something that is blocked
            if await db.pool().fetchval(
                    "SELECT 1 FROM alerts WHERE src_ip = $1::inet AND rule IN ('port_scan', 'host_sweep') "
                    "AND last_seen > now() - interval '24 hours' LIMIT 1", ip):
                continue  # a fast scan: it has its alert
            rating = corroborate(Rating("medium", f"a scan spread over {r['hours']} hours, slow enough to stay under the "
                                                  "port scan limits - a device looking around quietly (an intruder, a "
                                                  "bot), or a monitoring tool"), await evidence(ip, "slow_scan"), 1)
            await raise_alert(
                "slow_scan", rating, f"Slow scan from {ip}: {r['targets']} blocked targets on {r['hosts']} internal hosts in 24h",
                f"slow_scan:{ip}", src_ip=ip, count=r["hits"], mode="max", span=(r["first"], r["last"]),
                events={"source": "firewall", "src": ip, "action": "block"}, blocked="the firewall blocked the probes",
                description=f"{ip} tried {r['targets']} different host:port combinations ({r['hosts']} internal hosts, "
                            f"{r['ports']} ports, {r['hits']} packets) that the firewall blocked, spread over {r['hours']} "
                            f"different hours. Ports: {list(r['port_list'] or [])}. Your own monitoring / inventory tool? "
                            "Mute it (Mute similar…) or raise Settings › Coordinated attacks › Slow scan.")

    def _exposed_ports(self) -> dict[int, str]:
        """Settings › Coordinated attacks › Risky ports: 'port' or 'port name' per entry."""
        out: dict[int, str] = {}
        for part in (getattr(self.settings, "exposed_ports", "") or "").split(","):
            port, _, name = part.strip().partition(" ")
            if port.isdigit() and 0 < int(port) < 65536:
                out[int(port)] = name.strip() or EXPOSED_PORTS.get(int(port), "")
        return out

    async def exposed_services(self) -> None:
        """An internet address got a connection THROUGH to a service that should never be reachable from outside
        (a database, Docker, ADB, RDP, SMB, an AI model API ...): a port forward or rule that is too wide, UPnP, or
        IPv6 without a default-deny rule. One alert per service; the exposure watch covers the rule, this the use."""
        last, current = await self._watermark("exposed")
        ports = self._exposed_ports()
        if not ports or current <= last:
            await self._commit("exposed", current)
            return
        from .behavior import Matcher, internal_cidrs
        rows = await db.pool().fetch(
            "SELECT host(dst_ip) dst, dst_port port, count(*) n, count(DISTINCT src_ip) sources, min(ts) first, max(ts) last, "
            "(array_agg(DISTINCT host(src_ip)))[1:8] sample, max(data->>'label') label FROM events "
            "WHERE id > $1 AND id <= $2 AND source = 'firewall' AND action = 'pass' AND dst_port = ANY($3::int[]) "
            "AND src_ip IS NOT NULL AND dst_ip <<= ANY($4::cidr[]) AND NOT (src_ip <<= ANY($4::cidr[])) "
            "AND coalesce(direction, 'in') = 'in' "
            # the start of a connection: not the firewall's log line for a packet of a session your side opened
            "AND (coalesce(data->>'tcpflags', '') = '' OR (data->>'tcpflags' LIKE '%S%' AND data->>'tcpflags' NOT LIKE '%A%')) "
            "GROUP BY 1, 2", last, current, list(ports), internal_cidrs(self.settings))
        skip = [p.strip() for p in (getattr(self.settings, "exposed_ignore", "") or "").split(",") if p.strip()]
        skip_ips = Matcher(",".join(p for p in skip if not (p.count(":") == 1 and p.rsplit(":", 1)[1].isdigit())))
        for r in rows:
            dst = r["dst"]
            sample = [x for x in r["sample"] or [] if not self.internal(x)]
            if not self.internal(dst) or not sample or f"{dst}:{r['port']}" in skip or skip_ips.match(dst):
                continue
            name = ports.get(r["port"]) or f"port {r['port']}"
            rating = Rating("medium", f"{name} accepted a connection from the internet - a service that is attacked "
                                      "within minutes of being reachable, often without any login", sticky=True)
            flagged = []
            for x in sample[:5]:
                if fw := await self.crosslink.firewall_view(x):
                    flagged.append(f"{x}: {'; '.join(fw)}")
            if flagged:
                rating.up("the address that connected is a known attacker (" + " | ".join(flagged[:2]) + ")")
            await raise_alert(
                "exposed_service", rating, f"Reachable from the internet: {name} on {dst}:{r['port']}",
                f"exposed:{dst}:{r['port']}", dst_ip=dst, count=r["n"], span=(r["first"], r["last"]),
                events={"source": "firewall", "dst": dst, "port": r["port"], "action": "pass"},
                data={"port": r["port"], "service": name, "sources": sample},
                description=f"{r['n']} connection(s) from {r['sources']} internet address(es) (e.g. {', '.join(sample[:5])}) "
                            f"were ALLOWED in to {dst}:{r['port']} ({name})"
                            + (f", by rule “{r['label']}”" if r["label"] else "") + ". Check OPNsense › Firewall › NAT › "
                            "Port Forward and the WAN rules (and UPnP, and IPv6 rules: every device has a public IPv6 "
                            "address). Put it behind the VPN instead. On purpose? Settings › Coordinated attacks › "
                            "Exposed services to ignore.")
        await self._commit("exposed", current)

    async def canary_users(self) -> None:
        """Decoy accounts (Settings › Threat intel & traps › Canary usernames): names nobody uses, so any login attempt
        with one from inside the network is someone trying account names - and a successful one is a break-in."""
        last, current = await self._watermark("canary_user")
        names = {n.strip().lower() for n in (getattr(self.settings, "canary_users", "") or "").split(",") if n.strip()}
        if not names or current <= last:
            await self._commit("canary_user", current)
            return
        rows = await db.pool().fetch(
            "SELECT host(src_ip) ip, username, source, coalesce(host, '') host, "
            "array_agg(DISTINCT program) FILTER (WHERE program IS NOT NULL) programs, count(*) n, "
            "count(*) FILTER (WHERE action = 'login_success') ok, min(ts) first, max(ts) last FROM events "
            "WHERE id > $1 AND id <= $2 AND action IN ('login_failed', 'login_success') AND lower(username) = ANY($3::text[]) "
            "GROUP BY 1, 2, 3, 4", last, current, sorted(names))
        for r in rows:
            ip = r["ip"]
            inside = bool(ip) and self.internal(ip)
            if not inside and not r["ok"]:
                continue  # bots on the internet try every name: only a login that WORKED matters from there
            target = login_target(r["source"], r["host"], r["programs"])
            if r["ok"]:
                rating = Rating("critical", "a login with a decoy account SUCCEEDED - nobody should know or use it", sticky=True)
            else:
                rating = Rating("high", "a device INSIDE the network tried a decoy account - nobody legitimate uses that "
                                        "name, so something is trying account names", sticky=True)
            await raise_alert(
                "canary_user", rating,
                f"Decoy account '{r['username']}' {'LOGGED IN' if r['ok'] else 'tried'} on {target} from {ip or 'an unknown address'}",
                f"canary_user:{ip}:{r['username']}:{r['host'] or r['source']}", src_ip=ip, count=r["n"],
                span=(r["first"], r["last"]), events={"user": r["username"], "action": "login_failed,login_success"},
                description=f"{r['n']} login attempt(s) as '{r['username']}' on {target}"
                            + (f" from {ip}" if ip else "") + f" ({r['ok']} successful). The name is listed under Settings › "
                            "Threat intel & traps › Canary usernames.")
        await self._commit("canary_user", current)

    async def risky_services(self) -> None:
        await self.services.run(self._watermark, self._commit)

    async def compromised_logins(self) -> None:
        last, current = await self._watermark("comp_login")
        await self.coordination.compromised_login(last, current)
        await self._commit("comp_login", current)

    async def coordinated(self) -> None:
        await self.coordination.run()

    async def attack_chains(self) -> None:
        """Connect the dots: separate alerts about one address that together tell a story (MITRE ATT&CK stages).
        Outside → in: reconnaissance, then an attack, then access. Inside: a threat sign, then command & control or
        spreading - a compromised device.

        Only OPEN alerts count (and muted ones of devices set to "silent"): one you acknowledged or closed is known to you. Nor does a rule you closed as false
        positive for the same address in the last 30 days, and a chain needs at least one strong link: a rule that is
        a sign of compromise on its own (STRONG_CHAIN_RULES) or a behaviour alert rated high or critical."""
        rows = await db.pool().fetch(
            "SELECT host(coalesce(a.src_ip, a.dst_ip)) AS ip, array_agg(DISTINCT a.rule) AS rules, "
            "array_agg(DISTINCT a.rule) FILTER (WHERE a.severity IN ('high', 'critical')) AS serious, "
            "min(a.created_at) AS first, array_agg(a.id ORDER BY a.id) AS ids, "
            "bool_and(coalesce((a.data->>'blocked')::boolean, false)) AS all_blocked "
            "FROM alerts a WHERE (a.status = 'open' OR a.close_reason = 'muted') AND a.last_seen > now() - interval '24 hours' "
            "AND coalesce(a.src_ip, a.dst_ip) IS NOT NULL AND a.rule <> 'attack_chain' "
            "AND NOT EXISTS (SELECT 1 FROM alerts f WHERE f.rule = a.rule AND f.close_reason = 'false_positive' "
            "AND coalesce(f.src_ip, f.dst_ip) = coalesce(a.src_ip, a.dst_ip) AND f.last_seen > now() - interval '30 days') "
            "GROUP BY 1")
        for r in rows:
            ip, rules = r["ip"], set(r["rules"])
            internal = self.internal(ip)
            chain = INTERNAL_CHAIN if internal else EXTERNAL_CHAIN
            members_all = set().union(*(m for _, m in chain))
            stages = [name for name, members in chain if rules & members]
            if not internal and not {"Access", "Impact"} & set(stages):
                continue  # scans and attacks from the internet that got nowhere: background noise
            if len(stages) < 2:
                continue  # one kind of signal is what the alert of that rule already says
            if not (rules & STRONG_CHAIN_RULES & members_all or set(r["serious"] or ()) & members_all):
                continue  # only weak, low-severity behaviour signs (beaconing to a time server + a big download)
            sev = "critical" if len(stages) >= 3 else "high"
            if internal and await db.pool().fetchval(
                    "SELECT 1 FROM devices WHERE ip = $1::inet AND first_seen > now() - interval '48 hours' AND NOT trusted "
                    "LIMIT 1", ip):
                stages.insert(0, "New device")  # an unknown (untrusted) device that misbehaves right away: worse
                sev = "critical"
            story = " → ".join(f"{s} ({', '.join(sorted(rules & dict(chain).get(s, set())) or ['first seen < 48 h'])})"
                               for s in stages)
            why = ("an outside address went from probing to getting in" if not internal else
                   "several independent signs of a compromised device")
            await raise_alert(
                "attack_chain", Rating(sev, why, sticky=True),
                f"{'Attack chain from' if not internal else 'Possibly compromised device'} {ip}: {' → '.join(stages)}",
                f"chain:{ip}", src_ip=ip, events={"ip": ip}, data={"alerts": r["ids"], "stages": stages},
                blocked=r["all_blocked"] and "every step of it was blocked",
                description=f"Related open alerts in the last 24 hours: {story}. Look at them together (Alerts page, filter "
                            f"on {ip}); " + ("block the address and check the accessed account / service." if not internal
                                             else "isolate the device (UniFi › Block, or an OPNsense rule) and check it."))

    async def system_health(self) -> None:
        gws = await db.get_snapshot("gateways") or []
        from .wan import prefs
        ignored = set((await prefs())["ignored"])  # WAN quality › Ignore
        for gw in gws:
            if not isinstance(gw, dict) or gw.get("name") in ignored:
                continue
            status = str(gw.get("status", "")).lower()
            if status in ("down", "force_down") or str(gw.get("status_translated", "")).lower() == "offline":
                await raise_alert("gateway_down", Rating("high", "a gateway that is down usually means no internet (or a "
                                                                 "failover is active)"), f"Gateway {gw.get('name')} is DOWN",
                                  f"gw:{gw.get('name')}", description=str(gw))
            elif status in ("loss", "delay", "delay+loss"):
                await raise_alert("gateway_degraded", "low", f"Gateway {gw.get('name')} degraded ({status})",
                                  f"gwdeg:{gw.get('name')}", description=str(gw))
        rows = await db.pool().fetch(
            "SELECT DISTINCT ON (name, labels) name, labels, value FROM metrics WHERE ts > now() - interval '10 minutes' "
            "AND name IN ('disk_used_pct', 'memory_used_pct', 'pf_states_pct') ORDER BY name, labels, ts DESC")
        limits = {"disk_used_pct": 90, "memory_used_pct": 95, "pf_states_pct": 80}
        for r in rows:
            if r["value"] >= limits[r["name"]]:
                await raise_alert("resource", "medium", f"{r['name'].replace('_', ' ')} {r['labels']} at {r['value']:.0f}%",
                                  f"res:{r['name']}:{r['labels']}", description="Resource usage over threshold.")
        services = await db.get_snapshot("services")
        if isinstance(services, list):
            await self.check_services(services)
        fw = await db.get_snapshot("firmware") or {}
        if isinstance(fw, dict) and fw.get("status") in ("update", "upgrade"):
            await raise_alert("firmware", Rating("low", "updates often contain security fixes - install them in a quiet "
                                                        "moment (System › Firmware › Updates)"),
                              "OPNsense firmware updates available", "firmware",
                              description=str(fw.get("status_msg", "")))

    async def wan_quality(self) -> None:
        """Slow degradation of the internet line over a day (wan.py); every 15 minutes."""
        if self._due("wan_quality", 900):
            from . import wan
            await wan.check(self.settings)

    async def check_services(self, services: list[Any], now: float | None = None) -> None:
        """'Service is not running' only once a service has been stopped for ``service_down_grace`` minutes (Settings ›
        OPNsense): a restart after a config change or a quick stop / start stays quiet. The alert closes by itself
        when the service runs again."""
        now = time.time() if now is None else now
        grace = max(0, self.settings.service_down_grace) * 60
        up: list[str] = []
        down: set[str] = set()
        for svc in services:
            if not isinstance(svc, dict) or not svc.get("name"):
                continue
            name = str(svc["name"])
            if str(svc.get("running")) != "0" or str(svc.get("locked", "0")) == "1":
                up.append(f"svc:{name}")
                continue
            down.add(name)
            since = self._svc_down.setdefault(name, now)
            if now - since < grace:
                continue
            security = any(w in name.lower() for w in SECURITY_SERVICES)
            rating = Rating("medium", "a security service is down, so its protection and logging are missing") if security \
                else Rating("low", "a service is not running")
            desc = str(svc.get("description", ""))
            await raise_alert("service_stopped", rating, f"Service '{name}' is not running", f"svc:{name}",
                              description=(f"{desc}\n\n" if desc else "") + f"Stopped for {offline_for(now - since)}.")
        for name in list(self._svc_down):
            if name not in down:
                del self._svc_down[name]
        if up:
            await close_alerts("service_stopped", up, "the service is running again")

    # sources whose collection can be switched off in Settings: no "gone quiet" alert while it is off
    def _source_on(self, source: str) -> bool:
        st = self.settings
        return {"nginx": st.swag_enabled, "suricata": st.ids_pull,
                "crowdsec": st.crowdsec_pull or st.crowdsec_lapi_enabled, "qfeeds": st.qfeeds_pull,
                "fail2ban": st.fail2ban_enabled,
                "unifi": st.unifi_enabled and st.unifi_events}.get(source, True)

    async def source_silence(self) -> None:
        """A source that sends something nearly every hour (events in 44 of the 48 hours before) has had no event for
        ``source_silence_hours``: its collection stalled (or runs that far behind - counted by event time). Closes when
        events come back."""
        hours = self.settings.source_silence_hours
        if hours <= 0 or not self._due("source_silence", 300):
            return
        pool = db.pool()
        steady = [r["source"] for r in await pool.fetch(
            "SELECT source FROM event_rollup WHERE bucket >= date_trunc('hour', now()) - make_interval(hours => $1 + 48) "
            "AND bucket < date_trunc('hour', now()) - make_interval(hours => $1) AND n > 0 "
            "GROUP BY source HAVING count(DISTINCT bucket) >= 44", hours) if self._source_on(r["source"])]
        quiet = {r["s"]: r["last"] for r in await pool.fetch(
            "SELECT s, (SELECT max(ts) FROM events WHERE source = s) AS last FROM unnest($1::text[]) s "
            "WHERE NOT EXISTS (SELECT 1 FROM events WHERE source = s AND ts > now() - make_interval(hours => $2))",
            steady, hours)} if steady else {}
        for source, last in quiet.items():
            since = f"the newest is from {last.astimezone(timezone.utc).isoformat(timespec='minutes')}" if last else "none at all"
            await raise_alert(
                "source_silence", Rating("medium", "nothing from this source can be detected while it is quiet"),
                f"No {source} events for {hours}+ hours", f"source_silence:{source}",
                description=f"'{source}' normally sends events every hour, but Looking Glass has none from the last "
                            f"{hours} hours ({since}). Its collection stopped or runs that far behind: a log pull that "
                            "stalled, a plugin or service that stopped, a syslog target that was removed. Setup & status "
                            "shows whether its pull reports errors or left data out. If you switched this source off on "
                            "purpose, close this alert (or set Settings › Data › 'Alert when a source goes quiet' to 0).",
                events={"source": source}, mode="max")
        open_fps = [r["fingerprint"] for r in await pool.fetch(
            "SELECT fingerprint FROM alerts WHERE rule = 'source_silence' AND status <> 'closed'")]
        back = [fp for fp in open_fps if fp.split(":", 1)[1] not in quiet]
        if back:
            await close_alerts("source_silence", back, "events from this source arrive again")

    async def log_silence(self) -> None:
        if STATS.received:
            self._last_events_at = max(self._last_events_at, max(STATS.senders.values(), default=0))
        if STATS.received and time.time() - self._last_events_at > 900:
            await raise_alert("log_silence", Rating("medium", "without logs nothing can be detected; could be a reboot or an "
                                                              "outage, rarely tampering"),
                              "No syslog received from OPNsense for 15+ minutes", "log_silence",
                              description="Log forwarding stopped. Could be an outage, a reboot, a network problem or log tampering.")
