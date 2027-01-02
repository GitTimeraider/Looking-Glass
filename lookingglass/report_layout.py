"""One shape for every report, so the page, the PDF and the mail can print any of them.

A standard report (reports.build_report) stores its query results by name; reports for a device / network / tag
(scoped_reports.py) and the year in review (stats.py) store ``layout = "sections"`` with their own KPIs and tables.
``layout(data)`` turns both into::

    {"kpis": [{"l": label, "v": value, "prev": value before | None}],
     "sections": [{"title", "cols": [{"k", "l", "num", "fmt"}], "rows": [...], "note"}]}

fmt: "" | "num" | "bytes" (units of 1024: backups) | "size" (units of 1000: Unraid storage, traffic) | "time" | "pct" | "country".
"""
from __future__ import annotations

from datetime import datetime
from typing import Any
from zoneinfo import ZoneInfo


def _cols(*specs: str) -> list[dict[str, Any]]:
    """'key:Label' or 'key:Label:fmt' (a fmt, or 'n' for a plain number column)."""
    out = []
    for spec in specs:
        k, label, *rest = spec.split(":")
        fmt = rest[0] if rest else ""
        out.append({"k": k, "l": label, "num": fmt in ("n", "num", "bytes", "size", "pct"), "fmt": "num" if fmt == "n" else fmt})
    return out


# the tables of a standard report, in the order of the report page (web/templates/report_view.html keeps the same
# list for the browser): key in the data, the categories it belongs to ("*" = always), title, columns
STANDARD: list[tuple[str, str, str, list[dict[str, Any]]]] = [
    ("alerts", "*", "Alerts", _cols("severity:Sev", "title:Alert", "count:#:n", "status:Status")),
    ("top_blocked_sources", "opnsense", "Top blocked sources", _cols("ip:IP", "country:Country:country", "ports:Ports:n", "n:Hits:n")),
    ("top_blocked_ports", "opnsense", "Top blocked ports", _cols("port:Port", "proto:Proto", "sources:Sources:n", "n:Hits:n")),
    ("top_blocked_countries", "opnsense", "Blocked by country", _cols("country:Country:country", "ips:IPs:n", "n:Hits:n")),
    ("top_passed_inbound", "opnsense", "Allowed inbound from internet",
     _cols("dst:Destination", "port:Port", "proto:Proto", "sources:Sources:n", "n:Hits:n")),
    ("auth_failures", "opnsense unifi unraid", "Authentication failures", _cols("ip:IP", "source:Service", "users:Users", "n:Failures:n")),
    ("auth_success", "opnsense unifi unraid", "Successful logins", _cols("username:User", "ip:From", "program:Via", "n:#:n")),
    ("ids_signatures", "opnsense", "Suricata signatures", _cols("signature:Signature", "classification:Class", "n:Hits:n")),
    ("crowdsec_lapi_scenarios", "opnsense", "CrowdSec (SWAG / Docker) scenarios", _cols("scenario:Scenario", "ips:IPs:n", "n:Events:n")),
    ("crowdsec_scenarios", "opnsense", "CrowdSec (OPNsense) scenarios", _cols("scenario:Scenario", "ips:IPs:n", "n:Events:n")),
    ("fail2ban_jails", "opnsense", "fail2ban jails (SWAG)", _cols("jail:Jail", "bans:Bans:n", "ips:IPs:n", "matches:Matches:n")),
    ("honeypot_hits", "opnsense", "Honeypot hits", _cols("ip:IP", "country:Country:country", "what:What", "n:Hits:n", "crowdsec:CrowdSec")),
    ("qfeeds_hits", "opnsense", "Q-Feeds hits", _cols("src:Source", "dst:Destination", "direction:Dir", "n:Hits:n")),
    ("swag_sites", "opnsense", "SWAG: requests per site", _cols("site:Site", "ips:IPs:n", "errors:4xx/5xx:n", "n:Requests:n")),
    ("swag_blocked", "opnsense", "SWAG: blocked by CrowdSec / WAF / rate limit",
     _cols("ip:IP", "country:Country:country", "how:How", "n:Blocked:n")),
    ("web_status", "opnsense", "SWAG: web responses", _cols("status:Status", "n:Requests:n")),
    ("web_attack_tags", "opnsense", "SWAG: web attack patterns", _cols("tag:Pattern", "ips:IPs:n", "n:Requests:n")),
    ("web_top_clients", "opnsense", "SWAG: top clients", _cols("ip:IP", "country:Country:country", "errors:Errors:n", "n:Requests:n")),
    ("dns_top_domains", "opnsense", "DNS top domains", _cols("domain:Domain", "clients:Clients:n", "n:Queries:n")),
    ("dns_blocked", "opnsense", "DNS blocked", _cols("domain:Domain", "blocklist:List", "n:Hits:n")),
    ("dns_clients", "opnsense", "DNS clients", _cols("client:Client", "blocked:Blocked:n", "n:Queries:n")),
    ("top_talkers_internal", "opnsense", "Internal top talkers", _cols("ip:Host", "peers:Peers:n", "n:Events:n")),
    ("new_devices", "opnsense unifi", "New devices",
     _cols("mac:MAC", "ip:IP", "hostname:Hostname", "conn_where:Connected to", "first_seen:First seen:time")),
    ("clients_with_security_events", "opnsense unifi", "Clients with security events (UniFi + OPNsense)",
     _cols("name:Device", "ip:IP", "conn_where:Connected to", "fw:FW blocks:n", "dns:DNS blocked:n", "threats:Threats:n")),
    ("unifi_devices", "unifi", "UniFi access points / switches",
     _cols("device:Device", "offline:Offline:n", "restarts:Restarts:n", "poe:PoE drops:n", "n:Events:n")),
    ("unifi_clients", "unifi", "UniFi clients dropping off / roaming",
     _cols("client:Client", "mac:MAC", "disconnects:Disconnects:n", "roams:Roams:n", "n:Events:n")),
    ("unifi_events", "unifi", "UniFi events", _cols("action:Event", "clients:Clients:n", "n:Count:n")),
    ("unraid_storage", "unraid", "Unraid storage (now)",
     _cols("server:Server", "grp:Array / pool", "state:Array state", "used_pct:Used %:pct", "free:Free:size", "disks:Disks:n",
           "errors:Errors:n", "max_temp:Max °C:n")),
    ("unraid_notifications", "unraid", "Unraid notifications",
     _cols("importance:Level", "server:Server", "subject:Notification", "n:#:n", "last:Last:time")),
    ("unraid_container_logs", "unraid", "Container log errors / warnings",
     _cols("container:Container", "server:Server", "errors:Errors:n", "warnings:Warnings:n")),
    ("unraid_resources", "unraid", "Unraid CPU / memory",
     _cols("server:Server", "cpu_avg:CPU avg %:n", "cpu_max:CPU max %:n", "mem_avg:Mem avg %:n", "mem_max:Mem max %:n")),
    ("backups", "backups", "Backups",
     _cols("job:Job", "source:Tool", "ok:Successful:n", "warnings:Warnings:n", "failed:Failed:n", "added:Data added:bytes",
           "last_good:Last good:time")),
]

ALL_CATEGORIES = ("opnsense", "unifi", "unraid", "backups")


def _sum(rows: Any, key: str) -> int:
    return sum((r.get(key) or 0) for r in rows or [])


def standard_kpis(d: dict[str, Any]) -> list[dict[str, Any]]:
    """The numbers on top of a standard report, with the value of the period before when the report has it
    (Settings › Reports › Compare with the period before)."""
    cats = d.get("categories") or list(ALL_CATEGORIES)
    tot = d.get("totals") or {}
    fa = {r.get("action"): r.get("n") or 0 for r in d.get("firewall_actions") or []}
    sev = {r.get("severity"): r.get("n") or 0 for r in d.get("alerts_by_severity") or []}
    prev = d.get("previous") or {}
    ptot, pfa = prev.get("totals") or {}, prev.get("firewall_actions") or {}

    def p(value: Any) -> Any:
        return value if prev else None

    out: list[dict[str, Any]] = []
    if set(cats) & {"opnsense", "unifi", "unraid"}:
        out.append({"l": "Events", "v": sum(tot.values()), "prev": p(sum(ptot.values()))})
    out.append({"l": "Critical/high alerts", "v": sev.get("critical", 0) + sev.get("high", 0), "prev": None})
    out.append({"l": "Medium alerts", "v": sev.get("medium", 0), "prev": None})
    if prev and "alerts_new" in d:
        out.append({"l": "New alerts", "v": d["alerts_new"], "prev": prev.get("alerts_new")})
    if "opnsense" in cats:
        out += [{"l": "FW blocked", "v": fa.get("block", 0), "prev": p(pfa.get("block", 0))},
                {"l": "FW passed (logged)", "v": fa.get("pass", 0), "prev": p(pfa.get("pass", 0))},
                {"l": "DNS queries", "v": tot.get("unbound", 0), "prev": p(ptot.get("unbound", 0))},
                {"l": "Web requests", "v": tot.get("nginx", 0), "prev": p(ptot.get("nginx", 0))}]
    if "unifi" in cats:
        out += [{"l": "UniFi events", "v": tot.get("unifi", 0), "prev": p(ptot.get("unifi", 0))},
                {"l": "AP / switch offline", "v": _sum(d.get("unifi_devices"), "offline"), "prev": None}]
    if "unraid" in cats:
        out += [{"l": "Unraid notifications", "v": _sum(d.get("unraid_notifications"), "n"), "prev": None},
                {"l": "Container log errors", "v": _sum(d.get("unraid_container_logs"), "errors"), "prev": None}]
    if "backups" in cats:
        out += [{"l": "Successful backups", "v": _sum(d.get("backups"), "ok"), "prev": None},
                {"l": "Failed backups", "v": _sum(d.get("backups"), "failed"), "prev": None}]
    return out


def layout(data: dict[str, Any] | None) -> dict[str, Any]:
    d = data or {}
    if d.get("layout") == "sections":
        return {"kpis": list(d.get("kpis") or []), "sections": list(d.get("sections") or [])}
    cats = d.get("categories") or list(ALL_CATEGORIES)
    failed = set(d.get("failed") or [])
    sections = []
    for key, tag, title, cols in STANDARD:
        if tag != "*" and not set(tag.split()) & set(cats):
            continue
        sections.append({"title": title, "cols": cols, "rows": d.get(key) or [],
                         "note": "Could not be counted (the query took too long)." if key in failed else ""})
    return {"kpis": standard_kpis(d), "sections": sections}


# --------------------------------------------------------------- text ---
def fmt_num(v: Any) -> str:
    if v is None or v == "":
        return ""
    if isinstance(v, bool):
        return "yes" if v else "no"
    if isinstance(v, float) and not v.is_integer():
        return f"{v:,.1f}"
    try:
        return f"{int(v):,}"
    except (TypeError, ValueError):
        return str(v)


def fmt_bytes(v: Any, step: int = 1024) -> str:
    """In the same units as the web pages: LG.bytes (1024) and LG.size (1000) in app.js."""
    try:
        n = float(v)
    except (TypeError, ValueError):
        return ""
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < step or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= step
    return ""


def fmt_time(v: Any, tz: str = "UTC") -> str:
    if not v:
        return ""
    try:
        t = v if isinstance(v, datetime) else datetime.fromisoformat(str(v).replace("Z", "+00:00"))
        try:
            t = t.astimezone(ZoneInfo(tz or "UTC"))
        except Exception:  # noqa: BLE001 - unknown zone name: as stored
            pass
        return t.strftime("%Y-%m-%d %H:%M")
    except ValueError:
        return str(v)


def cell(value: Any, fmt: str = "", tz: str = "UTC") -> str:
    """One table cell as plain text (PDF, mail)."""
    if isinstance(value, (list, tuple)):
        return ", ".join(str(x) for x in value if x is not None)
    if fmt in ("bytes", "size"):
        return fmt_bytes(value, 1000 if fmt == "size" else 1024)
    if fmt == "time":
        return fmt_time(value, tz)
    if fmt == "pct":
        return "" if value in (None, "") else f"{float(value):.0f}%"
    if fmt == "num" or isinstance(value, (int, float)) and not isinstance(value, bool):
        return fmt_num(value)
    if isinstance(value, bool):
        return "yes" if value else "no"
    return "" if value is None else str(value)


def change(now: Any, before: Any) -> str:
    """'+12%' / '-40%' / 'new' against the period before; '' when there is nothing to compare."""
    if before is None or now is None:
        return ""
    try:
        now, before = float(now), float(before)
    except (TypeError, ValueError):
        return ""
    if before == 0:
        return "" if now == 0 else "new"
    pct = (now - before) / before * 100
    if abs(pct) < 0.5:
        return "±0%"
    return f"{pct:+.0f}%" if abs(pct) < 1000 else f"{now / before:.0f}×"
