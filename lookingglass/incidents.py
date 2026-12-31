"""Incidents (General › Incidents): related alerts collapsed into one case.

One attack rarely is one alert: a device that calls a malware domain also beacons, gets a threat-intel hit and an
attack chain; an attacker from the internet scans, brute-forces and trips the IDS. An incident puts the alerts about
one **device** (by MAC, whatever addresses it had) or one **internet address** together, with

* a status of its own (open › investigating › contained › closed),
* notes, a checklist of what to do (checklists.py), and a history of what was done with it,
* one timeline: its alerts and their comments, the notes, the blocks and what the device / address did.

Automatic grouping (Settings › Data & detection, every minute): as soon as ``incident_min_alerts`` open alerts of at
least ``incident_min_severity`` are about the same device or internet address within ``incident_window_hours``, an
incident is opened and those alerts go into it; later alerts about it join as long as it is not closed. An incident
closes by itself once all its alerts are closed (``incident_auto_close``). Alerts without
an address (a disk, a backup, a WAN line) are never grouped. You can also put any alerts together by hand (Alerts ›
select › Incident…), take one out again, and close an incident together with its alerts.

The subject of an alert: its source when that is one of your own devices or an internet address, otherwise (no
source, or only the destination is yours) the destination.
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
from datetime import datetime, timedelta, timezone
from typing import Any

from . import checklists, db
from .config import Settings
from .parsers.common import is_internal_ip, parse_networks

log = logging.getLogger(__name__)

STATUSES = ("open", "investigating", "contained", "closed")
SEVERITIES = ("info", "low", "medium", "high", "critical")
NOTE_MAX = 5000
TITLE_MAX = 200
_SEV = "array_position(ARRAY['info','low','medium','high','critical'], {})"


class IncidentError(ValueError):
    """A change that is refused, with a readable reason."""


def _ip(value: Any) -> str | None:
    try:
        return str(ipaddress.ip_interface(str(value)).ip) if value else None
    except ValueError:
        return None


def subject_of(alert: dict[str, Any], internal) -> str | None:
    """'device:<mac>' / 'ip:<address>' the alert is about, or None. ``internal(ip) -> bool``."""
    data = alert.get("data") if isinstance(alert.get("data"), dict) else {}
    dev = data.get("device") if isinstance(data.get("device"), dict) else {}
    src, dst = _ip(alert.get("src_ip")), _ip(alert.get("dst_ip"))
    if src:
        if not internal(src):
            return f"ip:{src}"  # an attacker from the internet
        mac = str(dev.get("mac") or "").lower()
        return f"device:{mac}" if mac else f"ip:{src}"
    if dst:
        return f"ip:{dst}"
    return None


async def describe(subject: str | None) -> dict[str, Any]:
    """Name, addresses and device of a subject, for titles and the page."""
    if not subject:
        return {"kind": "manual", "name": None, "ips": [], "mac": None}
    kind, _, value = subject.partition(":")
    pool = db.pool()
    if kind == "device":
        dev = await pool.fetchrow("SELECT mac, hostname, vendor, host(ip) ip, ips FROM devices WHERE mac = $1", value)
        ips = [x for x in dict.fromkeys(([dev["ip"]] if dev and dev["ip"] else []) +
                                        [_ip(i) for i in (dev["ips"] or [])] if dev else []) if x]
        return {"kind": "device", "mac": value, "ips": ips, "vendor": dev["vendor"] if dev else None,
                "name": (dev["hostname"] if dev else None) or (ips[0] if ips else value)}
    dev = await pool.fetchrow(
        "SELECT mac, hostname FROM devices WHERE ip = $1::inet OR $1::inet = ANY(coalesce(ips, '{}'::inet[])) "
        "ORDER BY last_seen DESC LIMIT 1", value)
    return {"kind": "ip", "mac": dev["mac"] if dev else None, "ips": [value],
            "name": f"{dev['hostname']} ({value})" if dev and dev["hostname"] else value}


async def _note(conn, iid: int, body: str, author: str | None = None, kind: str = "status") -> None:
    await conn.execute("INSERT INTO incident_notes (incident_id, author, kind, body) VALUES ($1, $2, $3, $4)",
                       iid, author, kind, body[:NOTE_MAX])
    await conn.execute("UPDATE incidents SET updated_at = now() WHERE id = $1", iid)


def _title(name: str | None, alerts: list[dict[str, Any]]) -> str:
    rules = list(dict.fromkeys(a["title"] for a in sorted(
        alerts, key=lambda a: -SEVERITIES.index(a["severity"]) if a["severity"] in SEVERITIES else 0)))
    head = f"{name}: " if name else ""
    return (head + (rules[0] if len(rules) == 1 else f"{len(alerts)} related alerts"))[:TITLE_MAX]


# ------------------------------------------------------- automatic grouping ---
async def group_once(s: Settings) -> dict[str, int]:
    """Put the open alerts that belong together into incidents. Returns what it did."""
    out = {"opened": 0, "added": 0}
    if not s.incident_auto:
        return out
    floor = SEVERITIES.index(s.incident_min_severity) if s.incident_min_severity in SEVERITIES else 2
    extra = parse_networks(s.internal_networks)
    pool = db.pool()
    rows = db.records(await pool.fetch(
        "SELECT id, rule, severity, title, host(src_ip) src_ip, host(dst_ip) dst_ip, data, created_at, last_seen FROM alerts "
        "WHERE incident_id IS NULL AND NOT incident_skip AND status IN ('open', 'acknowledged') "
        "AND last_seen > now() - make_interval(hours => $1) ORDER BY id", max(1, int(s.incident_window_hours))))
    groups: dict[str, list[dict[str, Any]]] = {}
    for a in rows:
        key = subject_of(a, lambda ip: is_internal_ip(ip, extra))
        if key:
            groups.setdefault(key, []).append(a)
    if not groups:
        return out
    running = {r["subject"]: r["id"] for r in await pool.fetch(
        "SELECT DISTINCT ON (subject) subject, id FROM incidents WHERE status <> 'closed' AND subject = ANY($1::text[]) "
        "ORDER BY subject, id DESC", list(groups))}
    for key, alerts in groups.items():
        iid = running.get(key)
        counted = [a for a in alerts if a["severity"] in SEVERITIES and SEVERITIES.index(a["severity"]) >= floor]
        if iid is None and len(counted) < max(2, int(s.incident_min_alerts)):
            continue
        async with pool.acquire() as conn, conn.transaction():
            if iid is None:
                name = (await describe(key))["name"]
                iid = await conn.fetchval("INSERT INTO incidents (title, subject, auto) VALUES ($1, $2, true) RETURNING id",
                                          _title(name, alerts), key)
                await _note(conn, iid, f"Opened automatically: {len(alerts)} alerts about {name} within "
                                       f"{int(s.incident_window_hours)} hours.")
                out["opened"] += 1
                log.info("incident #%d opened for %s (%d alerts)", iid, key, len(alerts))
            else:
                await _note(conn, iid, "Added automatically: " + "; ".join(f"#{a['id']} {a['title']}" for a in alerts)[:900])
            status = await conn.execute(
                "UPDATE alerts SET incident_id = $1 WHERE id = ANY($2::bigint[]) AND incident_id IS NULL", iid,
                [a["id"] for a in alerts])
            out["added"] += int(status.split()[-1])
            await checklists.apply(conn, iid)
    return out


async def close_finished(s: Settings) -> int:
    """Close the incidents whose alerts are all closed (Settings › Data & detection). One without alerts (just opened
    by hand) stays; one that is closed stays closed when an alert of it is opened again. Returns how many it closed."""
    if not s.incident_auto_close:
        return 0
    closed = 0
    async with db.pool().acquire() as conn, conn.transaction():
        rows = await conn.fetch(
            "SELECT i.id, (SELECT count(*) FROM alerts a WHERE a.incident_id = i.id) n FROM incidents i "
            "WHERE i.status <> 'closed' AND EXISTS (SELECT 1 FROM alerts a WHERE a.incident_id = i.id) "
            "AND NOT EXISTS (SELECT 1 FROM alerts a WHERE a.incident_id = i.id AND a.status <> 'closed') FOR UPDATE OF i")
        for r in rows:
            await conn.execute("UPDATE incidents SET status = 'closed', closed_at = now() WHERE id = $1", r["id"])
            await _note(conn, r["id"], f"Closed automatically: all {r['n']} alert(s) are closed.")
            closed += 1
            log.info("incident #%d closed: all its alerts are closed", r["id"])
    return closed


async def loop(s: Settings) -> None:
    await asyncio.sleep(45)
    await checklists.ensure_defaults()
    while True:
        try:
            await close_finished(s)  # first: a new alert about the same device then starts a new incident
            await group_once(s)
        except Exception:  # noqa: BLE001
            log.exception("grouping alerts into incidents failed")
        await asyncio.sleep(60)


# ------------------------------------------------------------------- reads ---
_LIST_SQL = f"""
SELECT i.*, coalesce(a.n, 0) AS alerts, coalesce(a.open, 0) AS alerts_open, a.severity, a.first_seen, a.last_seen,
       coalesce(n.n, 0) AS notes, t.n AS steps, t.done AS steps_done
FROM incidents i
LEFT JOIN LATERAL (SELECT count(*) n, count(*) FILTER (WHERE status <> 'closed') open, min(created_at) first_seen,
                          max(last_seen) last_seen,
                          (ARRAY['info','low','medium','high','critical'])[max({_SEV.format('severity')})] severity
                   FROM alerts WHERE incident_id = i.id) a ON true
LEFT JOIN LATERAL (SELECT count(*) n FROM incident_notes WHERE incident_id = i.id AND kind = 'note') n ON true
LEFT JOIN LATERAL (SELECT count(*) n, count(done_at) done FROM incident_steps WHERE incident_id = i.id AND NOT removed) t ON true
"""


async def listing(status: str = "active", limit: int = 300) -> list[dict[str, Any]]:
    cond = {"active": "WHERE i.status <> 'closed'", "closed": "WHERE i.status = 'closed'"}.get(status, "")
    rows = db.records(await db.pool().fetch(
        f"{_LIST_SQL} {cond} ORDER BY (i.status = 'closed'), coalesce(a.last_seen, i.updated_at) DESC LIMIT $1", limit))
    for r in rows:
        r["subject_info"] = await describe(r["subject"])
    return rows


async def counts() -> dict[str, int]:
    rows = await db.pool().fetch("SELECT status, count(*) n FROM incidents GROUP BY 1")
    out = {s: 0 for s in STATUSES}
    out.update({r["status"]: r["n"] for r in rows if r["status"] in out})
    out["active"] = sum(v for k, v in out.items() if k != "closed")
    return out


async def detail(iid: int, events: bool = True) -> dict[str, Any]:
    """The incident with its alerts, notes and one timeline (newest first)."""
    pool = db.pool()
    rows = db.records(await pool.fetch(f"{_LIST_SQL} WHERE i.id = $1", iid))
    if not rows:
        raise IncidentError("That incident does not exist (any more).")
    inc = rows[0]
    inc["subject_info"] = subj = await describe(inc["subject"])
    alerts = db.records(await pool.fetch(
        "SELECT id, created_at, last_seen, rule, severity, title, status, close_reason, host(src_ip) src_ip, "
        "host(dst_ip) dst_ip, count, data->'stages' AS stages FROM alerts WHERE incident_id = $1 "
        f"ORDER BY {_SEV.format('severity')} DESC, last_seen DESC", iid))
    ids = [a["id"] for a in alerts]
    comments: dict[int, list] = {}
    for c in await pool.fetch("SELECT alert_id, created_at, author, body FROM alert_comments "
                              "WHERE alert_id = ANY($1::bigint[]) ORDER BY created_at", ids):
        comments.setdefault(c["alert_id"], []).append(db.jsonable(dict(c)))
    notes = db.records(await pool.fetch("SELECT id, created_at, author, kind, body FROM incident_notes "
                                        "WHERE incident_id = $1 ORDER BY created_at DESC, id DESC", iid))
    items: list[dict[str, Any]] = []
    for a in alerts:
        items.append({"kind": "alert", "cat": "alert", "ts": a["created_at"], **a, "comments": comments.get(a["id"], [])})
    for n in notes:
        items.append({"kind": n["kind"], "cat": "case", "ts": n["created_at"], **n})
    # every address the case is about: the subject's and those of its alerts that are not your own network's peers
    ips = list(dict.fromkeys(subj["ips"] + [a["src_ip"] for a in alerts if a["src_ip"]]))
    start = min([a["created_at"] for a in alerts] + [inc["created_at"]])
    end = inc["closed_at"] or datetime.now(timezone.utc).isoformat()
    t0 = datetime.fromisoformat(start) - timedelta(hours=1)
    t1 = max(datetime.fromisoformat(end), datetime.fromisoformat(max([a["last_seen"] for a in alerts] + [start]))) \
        + timedelta(hours=1)
    truncated = False
    if ips or ids:
        for b in await pool.fetch(
                "SELECT id, host(ip) ip, created_at, expires_at, created_by, reason, auto, status, removed_at, kind AS block_kind "
                "FROM blocks WHERE (ip >>= ANY($1::inet[]) OR alert_id = ANY($4::bigint[])) AND created_at <= $3 "
                "AND (removed_at IS NULL OR removed_at >= $2)", ips, t0, t1, ids):
            d = db.jsonable(dict(b))
            items.append({"kind": "block", "cat": "response", "ts": d["created_at"], **d})
    # what the device / address did meanwhile (the same grouped lines as General › Timeline)
    if events and inc["subject"]:
        from . import timeline
        key, _, value = inc["subject"].partition(":")
        try:
            tl = await timeline.build(mac=value if key == "device" else None, ip=value if key == "ip" else None,
                                      start=t0.isoformat(), end=t1.isoformat())
            items += [i for i in tl["items"] if i["kind"] in ("events", "snooze", "first_seen")][:1500]
            truncated = tl["truncated"]
        except ValueError:  # the device is gone from the device list
            pass
    items.sort(key=lambda x: x["ts"] or "", reverse=True)
    return {**inc, "alert_list": alerts, "note_list": [n for n in notes if n["kind"] == "note"], "timeline": items,
            "steps": await checklists.steps(iid), "ips": ips, "start": t0.isoformat(), "end": t1.isoformat(), "truncated": truncated}


# ----------------------------------------------------------------- changes ---
def _clean_title(value: Any) -> str:
    title = " ".join(str(value or "").split())
    if not title:
        raise IncidentError("Give the incident a title.")
    return title[:TITLE_MAX]


async def create(title: Any, alert_ids: list[int], by: str | None, internal=is_internal_ip) -> int:
    """A new incident put together by hand. Without a title it is named after its alerts."""
    pool = db.pool()
    alerts = db.records(await pool.fetch(
        "SELECT id, severity, title, host(src_ip) src_ip, host(dst_ip) dst_ip, data FROM alerts WHERE id = ANY($1::bigint[])",
        alert_ids))
    if not str(title or "").strip():
        if not alerts:
            raise IncidentError("Give the incident a title.")
        title = _title(None, alerts)
    # all about one device / address: that is the subject, and later alerts about it join
    keys = {subject_of(a, internal) for a in alerts}
    subject = keys.pop() if len(keys) == 1 else None
    async with pool.acquire() as conn, conn.transaction():
        iid = await conn.fetchval("INSERT INTO incidents (title, subject, created_by) VALUES ($1, $2, $3) RETURNING id",
                                  _clean_title(title), subject, by)
        await _note(conn, iid, f"Opened by {by or '?'}" + (f" with {len(alerts)} alert(s)." if alerts else "."), by)
        if alerts:
            await conn.execute("UPDATE alerts SET incident_id = $1, incident_skip = false WHERE id = ANY($2::bigint[])",
                               iid, [a["id"] for a in alerts])
        await checklists.apply(conn, iid)
    return iid


async def update(iid: int, by: str | None, title: Any = None, status: str | None = None,
                 close_alerts: bool = False, reason: str | None = None) -> dict[str, Any]:
    """Rename and / or change the status. Closing can close its open alerts too (``reason``: resolved /
    false_positive, stored on the alerts as when you close them on the Alerts page)."""
    if status is not None and status not in STATUSES:
        raise IncidentError("Unknown status.")
    if reason not in (None, "", "resolved", "false_positive"):
        raise IncidentError("Unknown reason.")
    closed = 0
    async with db.pool().acquire() as conn, conn.transaction():
        cur = await conn.fetchrow("SELECT title, status FROM incidents WHERE id = $1 FOR UPDATE", iid)
        if not cur:
            raise IncidentError("That incident does not exist (any more).")
        if title is not None and _clean_title(title) != cur["title"]:
            await conn.execute("UPDATE incidents SET title = $2 WHERE id = $1", iid, _clean_title(title))
            await _note(conn, iid, f"Renamed to “{_clean_title(title)}”.", by)
        if status and status != cur["status"]:
            await conn.execute("UPDATE incidents SET status = $2, closed_at = CASE WHEN $2 = 'closed' THEN now() END "
                               "WHERE id = $1", iid, status)
            text = f"Status: {cur['status']} → {status}"
            if status == "closed" and close_alerts:
                done = await conn.execute(
                    "UPDATE alerts SET status = 'closed', close_reason = $2 WHERE incident_id = $1 AND status <> 'closed'",
                    iid, reason or "resolved")
                closed = int(done.split()[-1])
                text += f"; {closed} open alert(s) closed ({(reason or 'resolved').replace('_', ' ')})"
            await _note(conn, iid, text + ".", by)
    return {"ok": True, "alerts_closed": closed}


async def add_note(iid: int, body: Any, by: str | None) -> int:
    text = str(body or "").strip()
    if not text:
        raise IncidentError("The note is empty.")
    if len(text) > NOTE_MAX:
        raise IncidentError(f"A note can be at most {NOTE_MAX} characters.")
    async with db.pool().acquire() as conn, conn.transaction():
        if not await conn.fetchval("SELECT 1 FROM incidents WHERE id = $1", iid):
            raise IncidentError("That incident does not exist (any more).")
        nid = await conn.fetchval("INSERT INTO incident_notes (incident_id, author, kind, body) VALUES ($1, $2, 'note', $3) "
                                  "RETURNING id", iid, by, text)
        await conn.execute("UPDATE incidents SET updated_at = now() WHERE id = $1", iid)
    return nid


async def delete_note(nid: int) -> None:
    await db.pool().execute("DELETE FROM incident_notes WHERE id = $1 AND kind = 'note'", nid)


async def add_alerts(iid: int, alert_ids: list[int], by: str | None) -> int:
    """Put alerts into the incident (out of another one, if they were in one)."""
    async with db.pool().acquire() as conn, conn.transaction():
        if not await conn.fetchval("SELECT 1 FROM incidents WHERE id = $1", iid):
            raise IncidentError("That incident does not exist (any more).")
        rows = await conn.fetch("UPDATE alerts SET incident_id = $1, incident_skip = false WHERE id = ANY($2::bigint[]) "
                                "AND incident_id IS DISTINCT FROM $1 RETURNING id, title", iid, alert_ids)
        if rows:
            await _note(conn, iid, f"Added by {by or '?'}: " + "; ".join(f"#{r['id']} {r['title']}" for r in rows)[:900], by)
            await checklists.apply(conn, iid)
    return len(rows)


async def remove_alerts(iid: int, alert_ids: list[int], by: str | None) -> int:
    """Take alerts out; the automatic grouping does not put them back."""
    async with db.pool().acquire() as conn, conn.transaction():
        rows = await conn.fetch("UPDATE alerts SET incident_id = NULL, incident_skip = true WHERE id = ANY($2::bigint[]) "
                                "AND incident_id = $1 RETURNING id, title", iid, alert_ids)
        if rows:
            await _note(conn, iid, f"Taken out by {by or '?'}: " + "; ".join(f"#{r['id']} {r['title']}" for r in rows)[:900], by)
    return len(rows)


async def delete(iid: int) -> None:
    """Delete the incident and its notes. Its alerts stay, on their own (and are not grouped again)."""
    async with db.pool().acquire() as conn, conn.transaction():
        await conn.execute("UPDATE alerts SET incident_id = NULL, incident_skip = true WHERE incident_id = $1", iid)
        await conn.execute("DELETE FROM incident_notes WHERE incident_id = $1", iid)
        await conn.execute("DELETE FROM incident_steps WHERE incident_id = $1", iid)
        await conn.execute("DELETE FROM incidents WHERE id = $1", iid)


async def cleanup(days: int) -> None:
    """Housekeeping: closed incidents whose alerts are gone (retention) go after ``days``; notes go with them."""
    pool = db.pool()
    await pool.execute(
        "DELETE FROM incidents i WHERE status = 'closed' AND closed_at < now() - make_interval(days => $1) "
        "AND NOT EXISTS (SELECT 1 FROM alerts a WHERE a.incident_id = i.id)", days)
    await pool.execute("DELETE FROM incident_notes n WHERE NOT EXISTS (SELECT 1 FROM incidents i WHERE i.id = n.incident_id)")
    await pool.execute("DELETE FROM incident_steps n WHERE NOT EXISTS (SELECT 1 FROM incidents i WHERE i.id = n.incident_id)")
    await pool.execute("UPDATE alerts a SET incident_id = NULL WHERE incident_id IS NOT NULL "
                       "AND NOT EXISTS (SELECT 1 FROM incidents i WHERE i.id = a.incident_id)")
