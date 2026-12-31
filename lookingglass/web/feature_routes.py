"""API of the newer pages: global search, the device page, tags, export, bulk actions on alerts and the ATT&CK matrix.

Registered from app.py next to extra_routes. Every route is behind the login guard like the rest of /api.
"""
from __future__ import annotations

import csv
import io
import ipaddress
import json
import logging
import re
from datetime import datetime
from typing import Any
from zoneinfo import ZoneInfo

from fastapi import Body, FastAPI, HTTPException, Query, Request
from fastapi.responses import Response

from .. import alert_filters as af
from .. import app_config, db, event_filter, mitre
from ..config import Settings

log = logging.getLogger(__name__)

# pages the search box knows (path, title, extra words)
PAGES = [
    ("/", "Overview", "dashboard home"), ("/alerts", "Alerts", ""),
    ("/alerts/filters", "Alerts › Filters", "alert filters mute severity rules suppress recurring mute windows"), ("/incidents", "Incidents", "case related alerts"), ("/events", "Event search", "logs"),
    ("/timeline", "Timeline", "incident"), ("/blocks", "Blocked addresses", "block ban"),
    ("/snooze", "Snooze & maintenance", "mute"), ("/rules", "Custom rules", "detection rule builder"),
    ("/mitre", "ATT&CK matrix", "mitre tactics techniques"), ("/devices", "Devices", "clients hosts"),
    ("/geomap", "World map", "geo countries"),
    ("/consec", "Unraid › Container security", "vulnerabilities cve grype drift changes"),
    ("/system", "OPNsense", "system status firewall gateway hardware wan"),
    ("/unifi", "UniFi", "wifi switch"), ("/unraid", "Unraid", "docker containers disks"), ("/backups", "Backups", "backrest"),
    ("/reports", "Reports", "pdf weekly"), ("/stats", "Statistics & year in review", "month trend"),
    ("/ai", "AI Analyst", "chat"), ("/usage", "AI Analyst › Usage & cost", "tokens subscription"), ("/settings", "Settings", "configuration"),
    ("/transfer", "Configuration export / import", "backup settings migrate"), ("/setup", "Setup & status", "health"),
    ("/certs", "Certificates", "tls ssl https expiry"), ("/capacity", "Capacity & disks", "full forecast smart disk health"),
    ("/score", "Security score", "posture hardening improvements"), ("/checklists", "Incidents › Checklists", "response steps playbook"),
    ("/audit", "Audit log", ""), ("/account", "Account & MFA", "password passkey"),
]

SEVERITIES = ("info", "low", "medium", "high", "critical")


def _user(request: Request) -> str | None:
    user = getattr(request.state, "user", None)
    return user.get("username") if isinstance(user, dict) else None


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def _like(text: str) -> str:
    return "%" + text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


class Csv:
    """Rows -> CSV text with the export settings (delimiter, BOM for Excel, local or UTC times)."""

    def __init__(self, s: Settings) -> None:
        self.delim = {"comma": ",", "semicolon": ";", "tab": "\t"}.get(s.export_csv_delimiter, ",")
        self.bom = s.export_csv_bom
        self.tz = None
        if s.export_time == "local":
            try:
                self.tz = ZoneInfo(s.timezone or "UTC")
            except Exception:  # noqa: BLE001
                self.tz = None

    def cell(self, v: Any) -> Any:
        if v is None:
            return ""
        if isinstance(v, datetime):
            return (v.astimezone(self.tz) if self.tz else v).strftime("%Y-%m-%d %H:%M:%S") + ("" if self.tz else "Z")
        if isinstance(v, (dict, list, tuple)):
            return json.dumps(db.jsonable(v), ensure_ascii=False, separators=(",", ":"))
        text = str(v)
        # a cell that starts like a formula would run in Excel / LibreOffice: make it text
        return "'" + text if text[:1] in ("=", "+", "-", "@") and not re.fullmatch(r"-?\d+(\.\d+)?", text) else text

    def text(self, cols: list[str], rows: list[Any]) -> str:
        buf = io.StringIO()
        w = csv.writer(buf, delimiter=self.delim, lineterminator="\r\n")
        w.writerow(cols)
        for r in rows:
            w.writerow([self.cell(r[c]) for c in cols])
        return ("﻿" if self.bom else "") + buf.getvalue()


def export_response(s: Settings, name: str, fmt: str, cols: list[str], rows: list[Any]) -> Response:
    """The download of ``rows`` as CSV or JSON (``fmt``)."""
    stamp = datetime.now().strftime("%Y%m%d-%H%M")
    if fmt == "json":
        body = json.dumps([{c: db.jsonable(r[c]) for c in cols} for r in rows], ensure_ascii=False, indent=1)
        return Response(body, media_type="application/json",
                        headers={"Content-Disposition": f'attachment; filename="lookingglass-{name}-{stamp}.json"'})
    if fmt != "csv":
        raise HTTPException(400, "format: csv or json")
    return Response(Csv(s).text(cols, rows), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="lookingglass-{name}-{stamp}.csv"'})


def register(app: FastAPI, settings: Settings) -> None:
    # ------------------------------------------------------- global search ---
    @app.get("/api/search")
    async def search(q: str = Query("", max_length=200)):
        """The command palette (Ctrl+K): pages, devices, alerts, settings, custom rules and what to do with an address."""
        q = q.strip()
        top = max(1, settings.palette_max_results)
        out: list[dict[str, Any]] = []
        if not q:
            return {"groups": [{"label": "Pages", "items": [{"title": t, "href": p} for p, t, _ in PAGES]}]}
        low = q.lower()
        pages = [{"title": t, "href": p} for p, t, extra in PAGES if low in t.lower() or low in extra]
        if pages:
            out.append({"label": "Pages", "items": pages[:top]})
        pool = db.pool()
        if _is_ip(q):
            enc = q
            out.append({"label": f"Address {q}", "items": [
                {"title": "Events of this address (7 days)", "href": f"/events?ip={enc}&hours=168"},
                {"title": "Timeline of this address", "href": f"/timeline?ip={enc}&hours=168"},
                {"title": "Device page", "href": f"/device?ip={enc}"},
                {"title": "Block this address…", "href": f"/blocks?ip={enc}"},
            ]})
        like = _like(q)
        devs = await pool.fetch(
            "SELECT mac, host(ip) ip, hostname, vendor, tags, online FROM devices WHERE hostname ILIKE $1 OR host(ip) ILIKE $1 "
            "OR mac ILIKE $1 OR vendor ILIKE $1 OR notes ILIKE $1 OR EXISTS (SELECT 1 FROM unnest(tags) t WHERE t ILIKE $1) "
            "OR EXISTS (SELECT 1 FROM unnest(ips) x WHERE host(x) ILIKE $1) ORDER BY online DESC, last_seen DESC LIMIT $2",
            like, top)
        if devs:
            out.append({"label": "Devices", "items": [
                {"title": d["hostname"] or d["ip"] or d["mac"],
                 "sub": " · ".join(x for x in (d["ip"], d["mac"], d["vendor"], " ".join("#" + t for t in d["tags"] or [])) if x),
                 "href": f"/device?mac={d['mac']}"} for d in devs]})
        num = re.fullmatch(r"#?(\d{1,12})", q)
        alerts = await pool.fetch(
            "SELECT id, title, severity, status, last_seen FROM alerts WHERE " +
            ("id = $1" if num else "title ILIKE $1 OR rule ILIKE $1 OR host(src_ip) ILIKE $1 OR host(dst_ip) ILIKE $1") +
            " ORDER BY (status = 'open') DESC, last_seen DESC LIMIT $2", int(num.group(1)) if num else like, top)
        if alerts:
            out.append({"label": "Alerts", "items": [
                {"title": f"#{a['id']} {a['title']}", "sub": f"{a['severity']} · {a['status']}",
                 "href": f"/alerts?status=all#{a['id']}"} for a in alerts]})
        rules = await pool.fetch("SELECT id, name, enabled FROM custom_rules WHERE name ILIKE $1 ORDER BY name LIMIT $2", like, top)
        if rules:
            out.append({"label": "Custom rules", "items": [
                {"title": r["name"], "sub": "" if r["enabled"] else "paused", "href": f"/rules#{r['id']}"} for r in rules]})
        words = low.split()
        fields = [f for f in app_config.FIELDS
                  if all(w in f"{f.label} {f.key} {app_config.GROUPS.get(f.group, '')}".lower() for w in words)]
        if fields:
            from ..ai import SETTINGS_TABS
            tab = {"packages": "unraid"}
            out.append({"label": "Settings", "items": [
                # the recurring mute windows are a setting that is edited on the Alerts page (Filters tab)
                {"title": f.label, "sub": "Alerts › Filters", "href": "/alerts/filters#windows"} if f.group == "mute" else
                {"title": f.label, "sub": "Settings › " + SETTINGS_TABS.get(f.group, f.group),
                 "href": f"/settings#{tab.get(f.group, f.group)}"} for f in fields[:top]]})
        rule_hits = [(r, label) for r, label in af.RULE_LABELS.items() if low in r or low in label.lower()]
        if rule_hits:
            out.append({"label": "Detections", "items": [
                {"title": label, "sub": r, "href": f"/alerts?status=all&q={r}"} for r, label in rule_hits[:top]]})
        if not _is_ip(q):
            out.append({"label": "Search", "items": [{"title": f"Search events for “{q}”", "href": f"/events?q={q}&hours=168"}]})
        return {"groups": out}

    # ------------------------------------------------------------- tags ---
    @app.get("/api/tags")
    async def tags_list():
        rows = await db.pool().fetch("SELECT t tag, count(*) devices FROM devices, unnest(tags) t GROUP BY 1 ORDER BY 1")
        return {"tags": db.records(rows)}

    @app.post("/api/devices/bulk")
    async def devices_bulk(request: Request, payload: dict = Body(...)):
        """Several devices at once: add / remove tags, set the type, trusted, or delete them."""
        macs = [str(m).lower() for m in payload.get("macs") or []][:3000]
        if not macs:
            raise HTTPException(400, "Select at least one device.")
        pool = db.pool()
        try:
            add, remove = af.clean_tags(payload.get("add_tags")), af.clean_tags(payload.get("remove_tags"))
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        request.state.audit = {"devices": len(macs), **{k: v for k, v in payload.items() if k != "macs"}}
        if add or remove:
            await pool.execute(
                "UPDATE devices SET tags = (SELECT coalesce(array_agg(DISTINCT t ORDER BY t), '{}') FROM unnest(tags || $2::text[]) t "
                "WHERE NOT t = ANY($3::text[])) WHERE mac = ANY($1::text[])", macs, add, remove)
        if "device_type" in payload:
            from ..behavior import clean_type
            try:
                dtype = clean_type(payload["device_type"])
            except ValueError as exc:
                raise HTTPException(400, str(exc)) from exc
            await pool.execute("UPDATE devices SET device_type = $2 WHERE mac = ANY($1::text[])", macs, dtype)
        if isinstance(payload.get("trusted"), bool):
            await pool.execute("UPDATE devices SET trusted = $2 WHERE mac = ANY($1::text[])", macs, payload["trusted"])
        if payload.get("delete") is True:
            from ..detections import delete_devices
            await delete_devices(macs)
        return {"ok": True, "devices": len(macs)}

    # ------------------------------------------------------ device page ---
    @app.get("/api/device")
    async def device_detail(mac: str | None = None, ip: str | None = None, days: int = Query(7, ge=1, le=90)):
        """Everything about one device on one page (Devices › a device)."""
        pool = db.pool()
        cols = ("mac, hwaddr, host(ip) ip, hostname, name_source, vendor, interface, sources, lease_type, lease_expires, online, "
                "trusted, notes, first_seen, last_seen, conn_type, conn_where, conn_signal, limits, device_type, tags, "
                "(SELECT array_agg(DISTINCT host(x)) FROM unnest(coalesce(ips, '{}'::inet[]) || ip) x WHERE x IS NOT NULL) ips")
        row = None
        if mac:
            row = await pool.fetchrow(f"SELECT {cols} FROM devices WHERE mac = $1", mac.lower())
        elif ip:
            if not _is_ip(ip):
                raise HTTPException(400, "Not an IP address.")
            row = await pool.fetchrow(f"SELECT {cols} FROM devices WHERE ip = $1::inet OR $1::inet = ANY(ips) "
                                      "ORDER BY last_seen DESC LIMIT 1", ip)
        if not row:
            if ip and _is_ip(ip):  # an address without a device row (a server on another VLAN, an internet address)
                dev, ips = {"ip": ip, "ips": [ip], "unknown": True}, [ip]
            else:
                raise HTTPException(404, "This device is not (or no longer) in the device list.")
        else:
            dev = db.jsonable(dict(row))
            ips = [i for i in (dev.get("ips") or []) if i]
        secs = days * 86400
        out: dict[str, Any] = {"device": dev, "days": days}
        main_ip = dev.get("ip")
        if main_ip:
            risk = await pool.fetchrow("SELECT round(score::numeric, 1) score, parts, updated FROM risk_scores WHERE entity = $1", main_ip)
            out["risk"] = db.jsonable(dict(risk)) if risk else None
            out["risk_history"] = db.records(await pool.fetch(
                "SELECT day, round(score::numeric, 1) score FROM risk_history WHERE entity = $1 AND day > current_date - 90 "
                "ORDER BY day", main_ip))
            out["risk_threshold"] = (dev.get("limits") or {}).get("risk_threshold", settings.risk_threshold)
        out["alerts"] = db.records(await pool.fetch(
            "SELECT id, created_at, last_seen, rule, severity, title, status, count FROM alerts "
            "WHERE (src_ip = ANY($1::inet[]) OR dst_ip = ANY($1::inet[])) AND last_seen > now() - interval '90 days' "
            "ORDER BY (status = 'open') DESC, last_seen DESC LIMIT 100", ips))
        ev = "FROM events WHERE src_ip = ANY($1::inet[]) AND ts > now() - make_interval(secs => $2)"
        out["counts"] = dict(await pool.fetchrow(
            f"SELECT count(*) events, count(*) FILTER (WHERE action = 'block') blocked, "
            f"count(*) FILTER (WHERE source = 'unbound') dns, count(DISTINCT dst_ip) destinations {ev}", ips, secs))
        out["destinations"] = db.records(await pool.fetch(
            f"SELECT host(dst_ip) ip, max(dst_country) country, count(*) n, count(*) FILTER (WHERE action = 'block') blocked, "
            f"max(ts) last {ev} AND dst_ip IS NOT NULL GROUP BY dst_ip ORDER BY n DESC LIMIT 15", ips, secs))
        out["ports"] = db.records(await pool.fetch(
            f"SELECT dst_port port, proto, count(*) n, count(*) FILTER (WHERE action = 'block') blocked {ev} "
            f"AND dst_port IS NOT NULL GROUP BY 1, 2 ORDER BY n DESC LIMIT 15", ips, secs))
        out["domains"] = db.records(await pool.fetch(
            f"SELECT domain, count(*) n, max(ts) last {ev} AND domain IS NOT NULL GROUP BY 1 ORDER BY n DESC LIMIT 15", ips, secs))
        out["countries"] = db.records(await pool.fetch(
            f"SELECT dst_country country, count(*) n {ev} AND dst_country IS NOT NULL GROUP BY 1 ORDER BY n DESC LIMIT 15", ips, secs))
        out["inbound"] = db.records(await pool.fetch(
            "SELECT host(src_ip) ip, max(src_country) country, count(*) n, count(*) FILTER (WHERE action = 'block') blocked "
            "FROM events WHERE dst_ip = ANY($1::inet[]) AND ts > now() - make_interval(secs => $2) AND src_ip IS NOT NULL "
            "GROUP BY src_ip ORDER BY n DESC LIMIT 15", ips, secs))
        out["activity"] = db.records(await pool.fetch(
            f"SELECT date_trunc('hour', ts) t, count(*) events, count(*) FILTER (WHERE action = 'block') blocked {ev} "
            f"GROUP BY 1 ORDER BY 1", ips, secs))
        keys = [k for k in (dev.get("mac"), *ips) if k]
        out["traffic"] = db.records(await pool.fetch(
            "SELECT date_trunc('day', hour) AS day, sum(up) up, sum(down) down FROM device_traffic WHERE key = ANY($1::text[]) "
            "AND hour > now() - interval '30 days' GROUP BY 1 ORDER BY 1", keys))
        out["blocks"] = db.records(await pool.fetch(
            "SELECT id, ip::text ip, kind, created_at, expires_at, reason FROM blocks WHERE status = 'active' AND "
            "(host(ip) = ANY($1::text[]) OR mac = $2)", ips, dev.get("mac") or ""))
        out["learned"] = db.records(await pool.fetch(
            "SELECT kind, count(*) n, min(first_seen) since FROM device_profile WHERE key = ANY($1::text[]) GROUP BY 1 ORDER BY 1", keys))
        out["upload"] = {"enabled": settings.exfil_enabled, "factor": settings.exfil_factor, "min_mb": settings.exfil_min_mb,
                         "abs_mb": settings.exfil_abs_mb}
        return db.jsonable(out)

    # ------------------------------------------------------------ export ---
    EVENT_COLS = ["ts", "source", "host", "program", "severity", "action", "src_ip", "src_port", "dst_ip", "dst_port", "proto",
                  "interface", "direction", "username", "domain", "src_country", "dst_country", "message"]

    @app.get("/api/export/events")
    async def export_events(request: Request, format: str = "csv", hours: float = Query(24, gt=0)):  # noqa: A002
        """The Event search result as a file: the same filters as /api/events, up to Settings › Export & PDF › rows."""
        params = {k: v for k, v in request.query_params.items() if k not in ("limit", "offset", "format")}
        params["hours"] = hours
        try:
            where, args = event_filter.build(params)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        cols = EVENT_COLS + (["data"] if settings.export_include_data else [])
        args.append(settings.export_max_rows)
        try:
            rows = await db.pool().fetch(
                "SELECT ts, source, host, program, severity, action, host(src_ip) src_ip, src_port, host(dst_ip) dst_ip, dst_port, "
                "proto, interface, direction, username, domain, src_country, dst_country, message, data FROM events "
                f"WHERE {' AND '.join(where)} ORDER BY ts DESC LIMIT ${len(args)}", *args)
        except Exception as exc:  # noqa: BLE001
            raise HTTPException(400, f"invalid filter: {exc}") from exc
        request.state.audit = {"export": "events", "rows": len(rows), "format": format}
        return export_response(settings, "events", format, cols, rows)

    @app.get("/api/export/alerts")
    async def export_alerts(request: Request, format: str = "csv", status: str = "all",  # noqa: A002
                            hours: float = Query(24 * 30, gt=0), ids: str = ""):
        args: list[Any] = [hours * 3600, settings.export_max_rows]
        cond = ""
        if ids:
            try:
                args.append([int(i) for i in ids.split(",") if i.strip()])
            except ValueError as exc:
                raise HTTPException(400, "ids: numbers separated by commas") from exc
            cond = f"AND id = ANY(${len(args)}::bigint[])"
        elif status != "all":
            args.append(status.split(","))
            cond = f"AND status = ANY(${len(args)}::text[])"
        rows = await db.pool().fetch(
            "SELECT id, created_at, last_seen, rule, severity, status, close_reason, title, description, host(src_ip) src_ip, "
            "host(dst_ip) dst_ip, count, data->'tags' tags, data->'triage'->>'verdict' ai_verdict, data, "
            "(SELECT string_agg(coalesce(c.author, '?') || ': ' || c.body, ' | ' ORDER BY c.id) FROM alert_comments c "
            f"WHERE c.alert_id = alerts.id) comments FROM alerts WHERE last_seen > now() - make_interval(secs => $1) {cond} "
            "ORDER BY last_seen DESC LIMIT $2", *args)
        cols = ["id", "created_at", "last_seen", "rule", "severity", "status", "close_reason", "title", "description", "src_ip",
                "dst_ip", "count", "tags", "ai_verdict", "comments"] + (["data"] if settings.export_include_data else [])
        request.state.audit = {"export": "alerts", "rows": len(rows), "format": format}
        return export_response(settings, "alerts", format, cols, rows)

    @app.get("/api/export/devices")
    async def export_devices(request: Request, format: str = "csv"):  # noqa: A002
        rows = await db.pool().fetch(
            "SELECT mac, host(ip) ip, hostname, vendor, device_type, tags, trusted, online, interface, conn_type, conn_where, "
            "lease_type, first_seen, last_seen, notes, (SELECT round(r.score::numeric, 0) FROM risk_scores r "
            "WHERE r.entity = host(devices.ip)) risk, limits FROM devices ORDER BY last_seen DESC LIMIT $1", settings.export_max_rows)
        cols = ["mac", "ip", "hostname", "vendor", "device_type", "tags", "trusted", "online", "interface", "conn_type",
                "conn_where", "lease_type", "first_seen", "last_seen", "risk", "notes", "limits"]
        request.state.audit = {"export": "devices", "rows": len(rows), "format": format}
        return export_response(settings, "devices", format, cols, rows)

    # ----------------------------------------------- bulk actions: alerts ---
    @app.post("/api/alerts/bulk")
    async def alerts_bulk(request: Request, payload: dict = Body(...)):
        """One action on many alerts: comment, severity, or snooze what they are about. (Status: /api/alerts/status.)"""
        try:
            ids = [int(i) for i in payload.get("ids") or []][:5000]
        except (TypeError, ValueError) as exc:
            raise HTTPException(400, "ids must be numbers") from exc
        action = payload.get("action")
        if not ids:
            raise HTTPException(400, "Select at least one alert.")
        pool = db.pool()
        request.state.audit = {"alerts": ids[:50], "action": action}
        if action == "comment":
            text = str(payload.get("comment") or "").strip()
            if not text or len(text) > 5000:
                raise HTTPException(400, "The comment is empty or longer than 5000 characters.")
            n = await pool.fetch("INSERT INTO alert_comments (alert_id, author, body) SELECT id, $2, $3 FROM alerts "
                                 "WHERE id = ANY($1::bigint[]) RETURNING id", ids, _user(request), text)
            return {"ok": True, "updated": len(n)}
        if action == "severity":
            sev = payload.get("severity")
            if sev not in SEVERITIES:
                raise HTTPException(400, "severity: info, low, medium, high or critical")
            n = await pool.fetch(
                "UPDATE alerts SET data = jsonb_set(coalesce(data, '{}'::jsonb), '{severity_override}', jsonb_build_object("
                "'from', coalesce(data->'severity_override'->>'from', severity), 'to', $2::text, 'by', $3::text)), severity = $2 "
                "WHERE id = ANY($1::bigint[]) AND severity <> $2 RETURNING id", ids, sev, _user(request) or "user")
            return {"ok": True, "updated": len(n)}
        if action == "snooze":
            hours = float(payload.get("hours") or 0)
            if not 0 < hours <= 24 * 90:
                raise HTTPException(400, "hours: between 0 and 2160")
            rows = await pool.fetch("SELECT DISTINCT rule, host(src_ip) ip FROM alerts WHERE id = ANY($1::bigint[])", ids)
            rules = sorted({r["rule"] for r in rows})
            nets = sorted({r["ip"] for r in rows if r["ip"]}) if payload.get("by_address", True) else []
            if not rules:
                raise HTTPException(404, "These alerts no longer exist.")
            row = await pool.fetchrow(
                "INSERT INTO snoozes (created_by, name, starts_at, ends_at, networks, rules) VALUES ($1, $2, now(), "
                "now() + make_interval(secs => $3), $4, $5) RETURNING id",
                _user(request), str(payload.get("name") or f"Bulk snooze of {len(ids)} alert(s)")[:120], hours * 3600,
                ", ".join(nets), rules)
            from .. import snooze
            snooze.invalidate()
            return {"ok": True, "snooze": row["id"], "rules": rules, "networks": nets}
        raise HTTPException(400, "action: comment, severity or snooze")

    def _internal():
        from ..parsers.common import is_internal_ip, parse_networks
        extra = parse_networks(settings.internal_networks)
        return lambda ip: is_internal_ip(ip, extra)

    # --------------------------------------------------------- ATT&CK ---
    @app.get("/api/mitre")
    async def mitre_matrix(hours: float = Query(24 * 30, gt=0, le=24 * 400), status: str = "all"):
        args: list[Any] = [hours * 3600]
        cond = ""
        if status != "all":
            args.append(status.split(","))
            cond = "AND status = ANY($2::text[])"
        # one line per rule, severity and status; rules whose technique depends on the alert bring what decides it
        args += [list(mitre.DATA_RULES), list(mitre.SOURCE_RULES)]
        n = len(args)
        rows = await db.pool().fetch(
            f"SELECT rule, severity, status, CASE WHEN rule = ANY(${n - 1}::text[]) THEN jsonb_build_object('mitre', data->'mitre', "
            f"'rule_name', data->'rule_name', 'changes', data->'changes') END data, "
            f"CASE WHEN rule = ANY(${n}::text[]) THEN host(src_ip) END src_ip, "
            f"count(*) n FROM alerts WHERE last_seen > now() - make_interval(secs => $1) {cond} GROUP BY 1, 2, 3, 4, 5", *args)
        out = mitre.matrix([dict(r) for r in rows], settings.mitre_overrides,
                           af.RULE_LABELS, _internal())
        out["unmapped"] = [{"rule": r, "label": af.RULE_LABELS.get(r, r)} for r in out["unmapped"]]
        out["hours"] = hours
        return db.jsonable(out)

    @app.get("/api/mitre/scope")
    async def mitre_scope(rule: str = "", technique: str = "", tactic: str = "", custom: str = ""):
        """The names behind an alert filter that came from the matrix - the alerts page shows them."""
        known = mitre.catalogue()
        return {"rule": rule, "rule_label": (f"Custom rule: {custom}" if custom else af.RULE_LABELS.get(rule, rule)) if rule else "",
                "technique": technique, "technique_name": known.get(technique.upper(), ("", ""))[0] if technique else "",
                "tactic": next((label for _, key, label in mitre.TACTICS if key == tactic), "")}
