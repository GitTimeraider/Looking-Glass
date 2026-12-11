"""Reports for one device, one network or one tag (Reports › New report › For, a device's page › Report, and the
scheduled ones of Settings › Reports › Extra scheduled reports).

A scope is ``{"kind": "device" | "net" | "tag", "value": ...}``:

* device - a MAC address or an IP address: that device and every address it uses
* net    - a CIDR (192.168.30.0/24): every address in it; or an interface name as OPNsense shows it on the Devices
           page (e.g. "IoT"): the devices on that interface
* tag    - the devices that carry the tag (Devices › a device › Tags)

The report counts the events these addresses sent or received, their alerts and their traffic. It is stored like
any report (``reports.kind = 'scope'``) in the "sections" layout of report_layout.py, so the page, the PDF and the
mail print it without knowing what it is about.
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import re
from datetime import datetime, timezone
from typing import Any
from zoneinfo import ZoneInfo

from . import db, feature_config, notify
from .reports import report_due, report_mail, run_ai_summary

log = logging.getLogger(__name__)

KINDS = {"device": "Device", "net": "Network", "tag": "Tag"}
MAC_RE = re.compile(r"(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}", re.I)
DEV_COLS = "mac, host(ip) ip, ips, hostname, vendor, interface, tags, online, last_seen"


def clean_scope(raw: Any) -> dict[str, str]:
    """{'kind', 'value'} from a dict or 'kind:value'; raises ValueError."""
    if isinstance(raw, str):
        kind, _, value = raw.partition(":")
        raw = {"kind": kind, "value": value}
    if not isinstance(raw, dict):
        raise ValueError("scope: device:<MAC or IP>, net:<CIDR or interface> or tag:<tag>")
    kind, value = str(raw.get("kind") or "").strip().lower(), str(raw.get("value") or "").strip()
    if kind not in KINDS or not value:
        raise ValueError("scope: device:<MAC or IP>, net:<CIDR or interface> or tag:<tag>")
    if kind == "device" and MAC_RE.fullmatch(value):
        value = value.lower().replace("-", ":")
    elif kind == "device":
        try:
            value = str(ipaddress.ip_address(value))
        except ValueError as exc:
            raise ValueError(f"'{value}' is not a MAC address or an IP address") from exc
    elif kind == "tag":
        value = value.lstrip("#").lower()
    return {"kind": kind, "value": value[:120]}


async def resolve(scope: dict[str, str]) -> dict[str, Any]:
    """The devices and addresses of a scope: {label, devices, ips, macs, cidr}. ``cidr`` is set for a network given
    as CIDR (its events are matched by the network, also addresses that are not a known device)."""
    pool = db.pool()
    kind, value = scope["kind"], scope["value"]
    cidr = None
    if kind == "device":
        if MAC_RE.fullmatch(value):
            rows = await pool.fetch(f"SELECT {DEV_COLS} FROM devices WHERE mac = $1", value)
        else:
            rows = await pool.fetch(f"SELECT {DEV_COLS} FROM devices WHERE ip = $1::inet OR $1::inet = ANY(ips) "
                                    "ORDER BY last_seen DESC LIMIT 1", value)
        label = (rows[0]["hostname"] or rows[0]["ip"] or rows[0]["mac"]) if rows else value
    elif kind == "tag":
        rows = await pool.fetch(f"SELECT {DEV_COLS} FROM devices WHERE $1 = ANY(tags) ORDER BY hostname NULLS LAST, ip", value)
        label = f"#{value}"
    else:
        try:
            cidr = str(ipaddress.ip_network(value, strict=False))
            rows = await pool.fetch(f"SELECT {DEV_COLS} FROM devices WHERE ip <<= $1::cidr ORDER BY ip", cidr)
            label = cidr
        except ValueError:
            rows = await pool.fetch(f"SELECT {DEV_COLS} FROM devices WHERE lower(interface) = lower($1) ORDER BY ip", value)
            label = value
    devices = db.records(rows)
    ips: list[str] = []
    for d in devices:
        for ip in [d.get("ip"), *(d.get("ips") or [])]:
            ip = str(ip).split("/")[0] if ip else ""
            if ip and ip not in ips:
                ips.append(ip)
    if kind == "device" and not devices and not MAC_RE.fullmatch(value):
        ips = [value]  # an address that is not a known device (e.g. a server outside DHCP): by its address
    return {"label": label, "devices": devices, "ips": ips, "macs": [d["mac"] for d in devices], "cidr": cidr}


def _cols(*specs: str) -> list[dict[str, Any]]:
    from .report_layout import _cols as cols
    return cols(*specs)


async def build(scope: dict[str, str], hours: float = 168) -> dict[str, Any]:
    """The report data of a scope over the last ``hours``."""
    who = await resolve(scope)
    secs = float(hours) * 3600
    cidr, ips, macs = who["cidr"], who["ips"], who["macs"]
    title = f"{KINDS[scope['kind']]} {who['label']}"
    base: dict[str, Any] = {"layout": "sections", "hours": hours, "scope": {**scope, "label": who["label"]},
                            "subtitle": f"{title} · last {hours / 24:g} days" if hours >= 24 else f"{title} · last {hours:g} hours",
                            "devices": len(who["devices"]), "alerts": [], "alerts_by_severity": [], "kpis": [], "sections": []}
    dev_section = {"title": "Devices in this report", "cols": _cols("hostname:Device", "ip:IP", "mac:MAC", "vendor:Vendor",
                                                                    "interface:Interface", "tags:Tags", "last_seen:Last seen:time"),
                   "rows": [{**d, "ips": None} for d in who["devices"]]}
    if not cidr and not ips:
        base["sections"] = [{**dev_section, "note": "Nothing matches this scope (no such device, tag or interface)."}]
        return base

    # $2: the network or the addresses
    def cond(col: str) -> str:
        return f"{col} <<= $2::cidr" if cidr else f"{col} = ANY($2::inet[])"
    arg: Any = cidr if cidr else ips
    win = "ts > now() - make_interval(secs => $1)"
    either = f"({cond('src_ip')} OR {cond('dst_ip')})"
    queries: dict[str, str] = {
        "totals": f"SELECT source, count(*)::bigint n FROM events WHERE {win} AND {either} GROUP BY 1 ORDER BY 2 DESC",
        "fw": f"SELECT count(*) FILTER (WHERE action = 'block' AND {cond('src_ip')})::bigint out_block, "
              f"count(*) FILTER (WHERE action = 'block' AND {cond('dst_ip')})::bigint in_block, "
              f"count(*) FILTER (WHERE action = 'pass')::bigint passed FROM events WHERE source = 'firewall' AND {win} AND {either}",
        "dns": f"SELECT count(*)::bigint n, count(*) FILTER (WHERE action IN ('block', 'drop'))::bigint blocked FROM events "
               f"WHERE source = 'unbound' AND {win} AND {cond('src_ip')}",
        "blocked_out": f"SELECT host(dst_ip) dst, dst_port port, proto, max(dst_country) country, count(DISTINCT src_ip) devices, "
                       f"count(*) n FROM events WHERE source = 'firewall' AND action = 'block' AND {win} AND {cond('src_ip')} "
                       "GROUP BY 1, 2, 3 ORDER BY 6 DESC LIMIT 25",
        "blocked_in": f"SELECT host(src_ip) src, max(src_country) country, host(dst_ip) dst, dst_port port, count(*) n FROM events "
                      f"WHERE source = 'firewall' AND action = 'block' AND {win} AND {cond('dst_ip')} "
                      "GROUP BY 1, 3, 4 ORDER BY 5 DESC LIMIT 25",
        "countries": f"SELECT dst_country country, count(DISTINCT dst_ip) ips, count(*) FILTER (WHERE action = 'block') blocked, "
                     f"count(*) n FROM events WHERE {win} AND {cond('src_ip')} AND dst_country IS NOT NULL GROUP BY 1 ORDER BY 4 DESC LIMIT 25",
        "dns_top": f"SELECT domain, count(DISTINCT src_ip) clients, count(*) n FROM events WHERE source = 'unbound' AND {win} "
                   f"AND {cond('src_ip')} AND domain IS NOT NULL GROUP BY 1 ORDER BY 3 DESC LIMIT 25",
        "dns_blocked": f"SELECT domain, coalesce(data->>'blocklist', '') blocklist, count(DISTINCT src_ip) clients, count(*) n FROM events "
                       f"WHERE source = 'unbound' AND action IN ('block', 'drop') AND {win} AND {cond('src_ip')} "
                       "GROUP BY 1, 2 ORDER BY 4 DESC LIMIT 25",
        "threats": f"SELECT source, left(coalesce(message, data->>'scenario', action), 160) what, host(src_ip) src, host(dst_ip) dst, "
                   f"count(*) n, max(ts) last FROM events WHERE source IN ('suricata', 'crowdsec', 'qfeeds') AND {win} AND {either} "
                   "GROUP BY 1, 2, 3, 4 ORDER BY 5 DESC LIMIT 25",
        "logins": f"SELECT action, host(src_ip) src, username, coalesce(program, source) via, count(*) n, max(ts) last FROM events "
                  f"WHERE action IN ('login_failed', 'login_success') AND {win} AND {cond('src_ip')} "
                  "GROUP BY 1, 2, 3, 4 ORDER BY 5 DESC LIMIT 25",
        "per_device": f"SELECT host(src_ip) ip, count(*)::bigint n, count(*) FILTER (WHERE source = 'firewall' AND action = 'block') fw, "
                      "count(*) FILTER (WHERE source = 'unbound' AND action IN ('block', 'drop')) dns, "
                      "count(*) FILTER (WHERE source IN ('suricata', 'crowdsec', 'qfeeds')) threats FROM events "
                      f"WHERE {win} AND {cond('src_ip')} GROUP BY 1 ORDER BY 2 DESC LIMIT 25",
    }
    failed: list[str] = []

    async def run(name: str, sql: str) -> tuple[str, list[dict[str, Any]]]:
        try:
            async with db.heavy(hours), db.pool().acquire() as conn:
                return name, db.records(await conn.fetch(sql, secs, arg))
        except Exception as exc:  # noqa: BLE001 - one slow query leaves its table empty, not the report
            log.warning("scoped report section %s failed: %r", name, exc)
            failed.append(name)
            return name, []

    res = dict(await asyncio.gather(*(run(n, q) for n, q in queries.items())))
    pool = db.pool()
    alert_cond = f"({cond('src_ip')} OR {cond('dst_ip')} OR lower(data->>'mac') = ANY($3::text[]))"
    alerts = db.records(await pool.fetch(
        "SELECT id, severity, rule, title, host(src_ip) src, count, status, last_seen FROM alerts WHERE last_seen > now() - "
        f"make_interval(secs => $1) AND {alert_cond} ORDER BY array_position(ARRAY['critical','high','medium','low','info'], "
        "severity), last_seen DESC LIMIT 50", secs, arg, macs))
    by_sev = db.records(await pool.fetch(
        f"SELECT severity, count(*) n FROM alerts WHERE last_seen > now() - make_interval(secs => $1) AND {alert_cond} "
        "GROUP BY 1 ORDER BY array_position(ARRAY['critical','high','medium','low','info'], severity)", secs, arg, macs))
    traffic = db.records(await pool.fetch(
        "SELECT coalesce(d.hostname, host(d.ip), t.key) device, sum(t.up)::bigint up, sum(t.down)::bigint down FROM device_traffic t "
        "LEFT JOIN devices d ON d.mac = t.key WHERE t.hour > now() - make_interval(secs => $1) AND t.key = ANY($2::text[]) "
        "GROUP BY 1 ORDER BY 2 DESC LIMIT 25", secs, macs)) if macs else []

    names = {}
    for d in who["devices"]:
        for ip in [d.get("ip"), *(d.get("ips") or [])]:
            if ip:
                names[str(ip).split("/")[0]] = d.get("hostname") or ""
    for r in res["per_device"]:
        r["name"] = names.get(r.get("ip") or "", "")
    fw = (res["fw"] or [{}])[0]
    dns = (res["dns"] or [{}])[0]
    sev = {r["severity"]: r["n"] for r in by_sev}
    kpis = [
        {"l": "Devices", "v": len(who["devices"])},
        {"l": "Events", "v": sum(r["n"] for r in res["totals"])},
        {"l": "Critical/high alerts", "v": sev.get("critical", 0) + sev.get("high", 0)},
        {"l": "Alerts", "v": sum(sev.values())},
        {"l": "Blocked going out", "v": fw.get("out_block") or 0},
        {"l": "Blocked coming in", "v": fw.get("in_block") or 0},
        {"l": "DNS queries", "v": dns.get("n") or 0},
        {"l": "DNS blocked", "v": dns.get("blocked") or 0},
        {"l": "Threat detections", "v": sum(r["n"] for r in res["threats"])},
    ]
    if traffic:
        kpis += [{"l": "Uploaded", "v": sum(r["up"] or 0 for r in traffic), "fmt": "bytes"},
                 {"l": "Downloaded", "v": sum(r["down"] or 0 for r in traffic), "fmt": "bytes"}]

    def sec(title: str, key: str, rows: list[dict[str, Any]], *cols: str) -> dict[str, Any]:
        return {"title": title, "cols": _cols(*cols), "rows": rows,
                "note": "Could not be counted (the query took too long)." if key in failed else ""}
    sections = [
        sec("Alerts", "", alerts, "severity:Sev", "title:Alert", "count:#:n", "status:Status", "last_seen:Last seen:time"),
        sec("Activity per device", "per_device", res["per_device"], "name:Device", "ip:IP", "n:Events:n", "fw:FW blocks:n",
            "dns:DNS blocked:n", "threats:Threats:n"),
        sec("Blocked going out (firewall)", "blocked_out", res["blocked_out"], "dst:Destination", "port:Port", "proto:Proto",
            "country:Country:country", "devices:Devices:n", "n:Hits:n"),
        sec("Blocked coming in (firewall)", "blocked_in", res["blocked_in"], "src:Source", "country:Country:country",
            "dst:To", "port:Port", "n:Hits:n"),
        sec("Threat detections (Suricata / CrowdSec / Q-Feeds)", "threats", res["threats"], "source:By", "what:What", "src:Source",
            "dst:Destination", "n:Hits:n", "last:Last:time"),
        sec("Countries contacted", "countries", res["countries"], "country:Country:country", "ips:Addresses:n", "blocked:Blocked:n",
            "n:Events:n"),
        sec("DNS: most asked domains", "dns_top", res["dns_top"], "domain:Domain", "clients:Clients:n", "n:Queries:n"),
        sec("DNS: blocked domains", "dns_blocked", res["dns_blocked"], "domain:Domain", "blocklist:List", "clients:Clients:n", "n:Hits:n"),
        sec("Logins from these devices", "logins", res["logins"], "action:Result", "src:From", "username:User", "via:Via", "n:#:n",
            "last:Last:time"),
    ]
    if traffic:
        sections.append(sec("Traffic (UniFi counters)", "", traffic, "device:Device", "up:Uploaded:bytes", "down:Downloaded:bytes"))
    sections.append(sec("Events per source", "totals", res["totals"], "source:Source", "n:Events:n"))
    sections.append(dev_section)
    base.update({"kpis": kpis, "sections": sections, "alerts": alerts, "alerts_by_severity": by_sev, "failed": sorted(failed),
                 "firewall_actions": [{"action": "block", "n": (fw.get("out_block") or 0) + (fw.get("in_block") or 0)},
                                      {"action": "pass", "n": fw.get("passed") or 0}],
                 "totals": {r["source"]: r["n"] for r in res["totals"]}})
    return base


async def create(scope: dict[str, str], hours: float, name: str = "", ai_state: str | None = None) -> int:
    """Build and store a scoped report; returns its id."""
    data = await build(scope, hours)
    label = data["scope"]["label"]
    period = {24: "Daily", 168: "Weekly", 720: "Monthly"}.get(int(hours), f"{hours / 24:g}-day" if hours >= 24 else f"{hours:g}h")
    title = name or f"{period} report: {KINDS[scope['kind']].lower()} {label}"
    return await db.pool().fetchval(
        "INSERT INTO reports (period_h, title, data, kind, scope, ai_state) VALUES ($1, $2, $3, 'scope', $4, $5) RETURNING id",
        int(hours), title[:200], data, data["scope"], ai_state)


async def run_scheduled(settings: Any, analyst: Any, today: Any) -> list[int]:
    """Write the reports of Settings › Reports › Extra scheduled reports that are due today; returns their ids."""
    try:
        scopes = feature_config.parse_report_scopes(settings.report_scopes)
    except ValueError as exc:
        log.warning("Settings › Reports › Extra scheduled reports: %s", exc)
        return []
    made = []
    for sc in scopes:
        key = f"scope_report:{sc['name']}"
        if not report_due(await db.kv_get(key), today, sc["days"]):
            continue
        await db.kv_set(key, today.isoformat())
        try:
            scope = clean_scope({"kind": sc["kind"], "value": sc["value"]})
            rid = await create(scope, 24 * sc["days"], f"{sc['name']} {today.isoformat()}")
            made.append(rid)
            if settings.report_scopes_ai and settings.ai_enabled and analyst is not None:
                from . import ai_usage
                if not await ai_usage.over_budget(settings):
                    await run_ai_summary(analyst, rid)
            if sc["mail"] and settings.smtp_enabled:
                subject, text, body = await report_mail(rid, settings.mail_link_url or settings.public_url)
                await notify.send(settings, sc["mail"], subject, text, body, attachments=await attachment(rid, settings))
            log.info("scheduled report '%s' created (#%s)", sc["name"], rid)
        except Exception:  # noqa: BLE001 - one report failing does not stop the others
            log.exception("scheduled report '%s' failed", sc["name"])
    if settings.report_scopes_keep > 0:
        await db.pool().execute("DELETE FROM reports WHERE kind = 'scope' AND created_at < now() - make_interval(days => $1)",
                                int(settings.report_scopes_keep))
    return made


async def attachment(report_id: int, settings: Any) -> list[tuple[str, bytes, str]]:
    """The report's PDF as a mail attachment when Settings › Export & PDF › Attach the PDF to mailed reports is on."""
    if not getattr(settings, "pdf_attach_mail", False):
        return []
    try:
        from . import pdf
        row = await db.pool().fetchrow("SELECT * FROM reports WHERE id = $1", report_id)
        if not row:
            return []
        rep = dict(row)
        return [(pdf.filename(rep), await asyncio.to_thread(pdf.render, rep, settings), "application/pdf")]
    except Exception:  # noqa: BLE001 - the mail still goes out, without the file
        log.exception("making the PDF of report %s for the mail failed", report_id)
        return []


async def loop(settings: Any, analyst: Any) -> None:
    """At the hour of the scheduled report (Settings › Reports): the extra reports that are due."""
    while True:
        await asyncio.sleep(300)
        if not str(settings.report_scopes or "").strip():
            continue
        try:
            tz = ZoneInfo(settings.timezone or "UTC")
        except Exception:  # noqa: BLE001
            tz = timezone.utc
        now = datetime.now(tz)
        if now.hour != settings.ai_daily_report_hour:
            continue
        try:
            await run_scheduled(settings, analyst, now.date())
        except Exception:  # noqa: BLE001
            log.exception("extra scheduled reports failed")
