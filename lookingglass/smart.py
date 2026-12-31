"""SMART trends (Systems & devices › Capacity & disks › SMART): is a disk getting worse?

A single value says little: 8 reallocated sectors that have been 8 for two years are fine, 8 that were 0 last week are
not. So one value per disk, attribute and day is kept (``smart_daily``, two years) and what counts is growth.

The Unraid API only tells "OK" or not, and asking it wakes every disk. No disk is ever touched for this; the values come
from
* folder        - ``/var/local/emhttp/smart`` of the Unraid server, mounted read only: the SMART table emhttp itself
                  saves for the disks that are spinning anyway (Settings › Capacity & disks). Everything, every day;
* notification  - Unraid's own warnings ("reallocated sector ct is 8"), which are collected anyway. Without the
                  folder: only values Unraid warned about, when it did;
* array         - the read errors of the array state (always).
"""
from __future__ import annotations

import asyncio
import logging
import os
import re
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from . import db
from .config import Settings
from .feature_config import smart_dirs

log = logging.getLogger(__name__)

# attribute -> (label, severity of growth or None = only shown, what it means)
ATTRS: dict[str, tuple[str, str | None, str]] = {
    "5": ("Reallocated sectors", "medium", "the disk replaces bad sectors by spare ones"),
    "187": ("Reported uncorrectable", "medium", "reads the disk could not correct"),
    "197": ("Pending sectors", "medium", "sectors that could not be read and wait to be replaced"),
    "198": ("Offline uncorrectable", "medium", "bad sectors found by the disk's own test"),
    "199": ("CRC errors", "low", "errors between disk and controller: nearly always the cable or its connector, not the disk"),
    "media": ("Media errors (NVMe)", "medium", "data the SSD could not read back"),
    "defects": ("Grown defects (SAS)", "medium", "the disk replaces bad blocks by spare ones"),
    "io": ("Read errors (Unraid)", None, "since the server started"),
    "wear": ("Wear used % (NVMe)", None, "of the write endurance the maker promises"),
    "9": ("Power-on hours", None, ""),
}
COUNTERS = [a for a in ATTRS if a not in ("wear", "9")]
_ATA = re.compile(r"^\s*(\d+)\s+(\S+)\s+0x[0-9a-fA-F]+\s+\d+\s+\d+\s+\S+\s+(?:Pre-fail|Old_age)\s+\S+\s+\S+\s+(\d+)", re.M)
_TEXT = {"media": r"^Media and Data Integrity Errors:\s+([\d,.]+)", "wear": r"^Percentage Used:\s+(\d+)%",
         "9": r"^Power On Hours:\s+([\d,.]+)", "defects": r"^Elements in grown defect list:\s+(\d+)"}
_TITLE = re.compile(r"(?:^|\s)(\S.*?)\s+SMART health \[(\d+)\]")
_SUBJECT = re.compile(r" is (\d+)\s*$")


def parse(text: str) -> dict[str, int]:
    """The output of ``smartctl -A`` (ATA, NVMe or SAS) -> {attribute: raw value} of the attributes above."""
    out = {m[1]: int(m[3]) for m in _ATA.finditer(text) if m[1] in ATTRS}
    for key, rx in _TEXT.items():
        if key not in out and (m := re.search(rx, text, re.M)):
            out[key] = int(re.sub(r"\D", "", m[1]) or 0)
    return out


def disk_name(text: str) -> str:
    """'Unraid Disk 3' -> disk3, 'Parity disk' -> parity: as the array names its disks."""
    t = re.sub(r"^unraid\s+", "", text.strip().lower())
    return re.sub(r"\s+", "", re.sub(r"(?<=\w)\s+disk$", "", t))


def parse_notification(title: Any, subject: Any) -> tuple[str, str, int] | None:
    """(disk, attribute, value) of one of Unraid's SMART warnings."""
    t, v = _TITLE.search(str(title or "")), _SUBJECT.search(str(subject or ""))
    return (disk_name(t[1]), t[2], int(v[1])) if t and v and t[2] in ATTRS else None


def read_folder(path: str) -> list[tuple[str, date, dict[str, int]]]:
    """(disk, day, values) of every file; raises OSError when the folder is not there. Blocking."""
    out = []
    for e in os.scandir(path):
        if not e.is_file(follow_symlinks=False) or not re.fullmatch(r"[\w.-]{1,64}", e.name):
            continue
        st = e.stat()
        if not 0 < st.st_size <= 256 * 1024:
            continue
        values = parse(Path(e.path).read_text(errors="replace"))
        if values:
            out.append((e.name, datetime.fromtimestamp(st.st_mtime, timezone.utc).date(), values))
    return out


def trend(rows: list[tuple[date, int]], window: int, today: date | None = None) -> dict[str, Any]:
    """rows: (day, value), oldest first, of one disk. Growth inside the window: the sum of the increases, so a counter
    that starts again (read errors after a reboot) does not hide it."""
    since = (today or datetime.now(timezone.utc).date()) - timedelta(days=window)
    before = [r for r in rows if r[0] <= since][-1:]
    use = before + [r for r in rows if r[0] > since]
    steps = [(b[0], b[1] - a[1]) for a, b in zip(use, use[1:]) if b[1] > a[1]]
    last = rows[-1][1]
    return {"value": last, "first": use[0][1] if use else last, "growth": sum(n for _, n in steps), "grew": len(steps),
            "last_growth": steps[-1][0] if steps else None,
            "state": "growing" if steps else "stable" if last else "clean"}


async def collect(s: Settings) -> dict[str, str]:
    """Store today's values. Returns per server where they came from, or what is wrong with its folder."""
    pool = db.pool()
    servers = [dict(r) for r in await pool.fetch("SELECT id, name FROM unraid_servers WHERE enabled ORDER BY id")]
    folders, status = smart_dirs(s.smart_dirs), {}
    first = not await pool.fetchval("SELECT EXISTS (SELECT 1 FROM smart_daily)")
    today = datetime.now(timezone.utc).date()
    for srv in servers:
        sid, rows = srv["id"], []
        snap = await db.get_snapshot(f"unraid:{sid}:storage") or {}
        if not snap.get("groups"):  # not read yet: without the serials the history of a disk would start twice
            status[srv["name"]] = "waiting"
            continue
        serial: dict[str, str] = {}
        for m in (m for g in snap.get("groups") or [] for m in g.get("members") or []):
            name = str(m.get("name") or "")
            serial[name] = str(m.get("id") or "")[:200]
            try:
                if name and m.get("numErrors") is not None:
                    rows.append((name, "io", today, int(m["numErrors"]), "array"))
            except (TypeError, ValueError):
                pass
        folder = folders.get(srv["name"].lower()) or (folders.get("") if len(servers) == 1 else None)
        status[srv["name"]] = "notifications"
        if folder:
            try:
                found = await asyncio.to_thread(read_folder, folder)
                rows += [(d, a, day, v, "folder") for d, day, values in found for a, v in values.items()]
                status[srv["name"]] = "folder" if found else f"error: no SMART data in {folder}"
            except OSError as exc:
                status[srv["name"]] = f"error: {folder}: {exc.strerror or exc}"
        for r in await pool.fetch(
                "SELECT ts, data->>'title' title, data->>'subject' subject FROM events WHERE source = 'unraid' AND program = 'notification' "
                "AND (data->>'server_id')::bigint = $1 AND data->>'title' LIKE '%SMART health [%' "
                "AND ts > now() - make_interval(days => $2) ORDER BY ts", sid, 400 if first else 3):
            if got := parse_notification(r["title"], r["subject"]):
                rows.append((got[0], got[1], r["ts"].astimezone(timezone.utc).date(), got[2], "notification"))
        await pool.executemany(
            "INSERT INTO smart_daily (server_id, disk, serial, attr, day, value, source) VALUES ($1, $2, $3, $4, $5, $6, $7) "
            "ON CONFLICT (server_id, disk, serial, attr, day) DO UPDATE SET value = EXCLUDED.value, source = EXCLUDED.source "
            # a warning never replaces what the disk's own table said that day
            "WHERE smart_daily.source <> 'folder' OR EXCLUDED.source = 'folder'",
            [(sid, d, serial.get(d, ""), a, day, v, src) for d, a, day, v, src in rows])
    await pool.execute("DELETE FROM smart_daily WHERE day < current_date - 730")
    return status


async def disks(s: Settings) -> list[dict[str, Any]]:
    """Every disk with the trend of its attributes, the ones that get worse first."""
    names = {r["id"]: r["name"] for r in await db.pool().fetch("SELECT id, name FROM unraid_servers")}
    series: dict[tuple, dict[str, list]] = {}
    source: dict[tuple, str] = {}
    for r in await db.pool().fetch("SELECT * FROM smart_daily ORDER BY day"):
        k = (r["server_id"], r["disk"], r["serial"])
        series.setdefault(k, {}).setdefault(r["attr"], []).append((r["day"], r["value"]))
        source[(*k, r["attr"])] = r["source"]
    # a replaced disk keeps its slot: only the one seen last is in it now
    newest: dict[tuple, tuple] = {}
    for k, attrs in series.items():
        last = max(rows[-1][0] for rows in attrs.values())
        if k[:2] not in newest or last >= newest[k[:2]][0]:
            newest[k[:2]] = (last, k)
    out = []
    for last, k in newest.values():
        if k[0] not in names:
            continue
        attrs = {a: {**trend(rows, s.smart_window_days), "label": ATTRS[a][0], "means": ATTRS[a][2], "source": source[(*k, a)],
                     "points": rows[-400:]} for a, rows in series[k].items() if a in ATTRS}
        bad = [a for a in COUNTERS if a in attrs and attrs[a]["state"] == "growing"]
        some = [a for a in COUNTERS if a in attrs and attrs[a]["value"]]
        out.append({"server_id": k[0], "server": names[k[0]], "disk": k[1], "serial": k[2], "last": last, "attrs": attrs,
                    "state": "growing" if bad else "stable" if some else "clean"})
    order = {"growing": 0, "stable": 1, "clean": 2}
    return sorted(out, key=lambda d: (order[d["state"]], d["server"], d["disk"]))


async def run_once(s: Settings) -> dict[str, Any]:
    from .detections import close_alerts, raise_alert
    status = await collect(s)
    await db.kv_set("smart:status", status)
    keep, growing = set(), 0
    for d in await disks(s) if s.smart_alerts else []:
        where = f"{d['server']}: {d['disk']}"
        for a, t in d["attrs"].items():
            label, sev, means = ATTRS[a]
            if a == "wear" and t["value"] >= 90:
                fp = f"smart_growth:{d['server_id']}:{d['disk']}:wear:{t['value'] // 10}"
                keep.add(fp)
                await raise_alert("smart_growth", "medium", f"{where} is worn: {t['value']}% of its write endurance used", fp,
                                  "The SSD may keep working for a long time, but plan its replacement.", mode="max",
                                  data={"server_id": d["server_id"], "disk": d["disk"], "attr": a})
            # Unraid's own warning is an alert already (unraid_notification)
            if not sev or t["state"] != "growing" or t["source"] != "folder":
                continue
            growing += 1
            # the value is part of the fingerprint: one you closed comes back only when it grew again
            fp = f"smart_growth:{d['server_id']}:{d['disk']}:{a}:{t['value']}"
            keep.add(fp)
            if sev == "medium" and (t["grew"] >= 3 or t["growth"] >= 50):
                sev = "high"
            await raise_alert(
                "smart_growth", sev, f"{where}: {label.lower()} went from {t['first']} to {t['value']}", fp,
                f"{label} = {means}. It grew by {t['growth']} on {t['grew']} day{'s' if t['grew'] != 1 else ''} in the last "
                f"{s.smart_window_days} days, last on {t['last_growth']}. " +
                ("Reseat or replace the cable; the count never goes down, it only has to stop growing." if a == "199" else
                 "A disk that keeps getting worse usually fails: check your backup, run an extended SMART test in the Unraid "
                 "web UI (Main › the disk › Self-test) and have a replacement ready."), mode="max",
                data={"server_id": d["server_id"], "disk": d["disk"], "attr": a})
    gone = [r["fingerprint"] for r in await db.pool().fetch(
        "SELECT fingerprint FROM alerts WHERE rule = 'smart_growth' AND status <> 'closed'") if r["fingerprint"] not in keep]
    if gone:
        await close_alerts("smart_growth", gone, f"it stopped growing for {s.smart_window_days} days, or a newer alert has the new value")
    return {"growing": growing, "servers": status}
