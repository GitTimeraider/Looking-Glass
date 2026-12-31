"""Capacity forecast (Systems & devices › Capacity & disks): when is it full?

Once an hour the daily average of everything that can fill up goes into ``capacity_daily`` (it outlives the metrics):
OPNsense disks, the Unraid array, pools, disks and shares, this database and the backup repositories. The trend is the
Theil-Sen slope over the last days (the median of all slopes between two days), so one odd day does not move it. What
was freed at once (a cleanup, a bigger disk) starts a new trend. Percent where the source knows its size; the database
and repositories need a limit of yours (Settings › Capacity & disks) before there is a date.
"""
from __future__ import annotations

import logging
from datetime import date, datetime, timedelta, timezone
from statistics import median
from typing import Any

from . import db
from .config import Settings
from .feature_config import capacity_limits, lines

log = logging.getLogger(__name__)

# kind -> (label, metric with percent values or None)
KINDS: dict[str, tuple[str, str | None]] = {
    "opnsense": ("OPNsense disk", "disk_used_pct"), "pools": ("Unraid array / pool", "unraid_pool_used_pct"),
    "disks": ("Unraid disk", "unraid_disk_used_pct"), "shares": ("Unraid share", "unraid_share_used_pct"),
    "database": ("Looking Glass database", None), "repositories": ("Backup repository", None)}
DROP = 5.0  # percent (of the size) freed from one day to the next = a new start


def slope(points: list[tuple[int, float]]) -> float:
    """Theil-Sen: the median slope per day."""
    s = [(b[1] - a[1]) / (b[0] - a[0]) for i, a in enumerate(points) for b in points[i + 1:] if b[0] != a[0]]
    return median(s) if s else 0.0


def forecast(points: list[tuple[int, float]], now_used: float, total: float | None, min_days: int = 7) -> dict[str, Any]:
    """points: (day number, used), oldest first; used and total in the same unit. status: learning (too few days),
    stable, growing, shrinking, full; ``eta_days`` only when growing towards a known size."""
    out: dict[str, Any] = {"status": "learning", "per_day": None, "eta_days": None}
    if total and now_used >= total * 0.995:
        return {**out, "status": "full", "eta_days": 0.0}
    size = total or max([v for _, v in points] + [now_used, 1.0])
    drops = [i for i in range(1, len(points)) if points[i - 1][1] - points[i][1] > size * DROP / 100]
    if drops and len(drops) <= 2:  # more often: it goes up and down all the time (a cache pool), that is its trend
        points = points[drops[-1]:]
    if len(points) < 2 or points[-1][0] - points[0][0] + 1 < min_days:
        return out
    per_day, span = slope(points), points[-1][0] - points[0][0]
    noise = median(abs(v - (points[-1][1] - per_day * (points[-1][0] - d))) for d, v in points)
    out["per_day"] = per_day
    moved = abs(per_day) * span
    if moved < size * 0.005 or moved < noise * 1.5:
        return {**out, "status": "stable"}
    if per_day < 0:
        return {**out, "status": "shrinking"}
    return {**out, "status": "growing", "eta_days": max(0.0, (total - now_used) / per_day) if total else None}


async def collect() -> None:
    """The values nothing else records, then the daily averages."""
    pool = db.pool()
    rows: list[tuple[str, str, float]] = [
        ("db_size_bytes", "", float(await pool.fetchval("SELECT pg_database_size(current_database())")))]
    for r in await pool.fetch("SELECT s.id, n.data FROM unraid_servers s JOIN snapshots n ON n.key = 'unraid:' || s.id || ':shares' "
                              "WHERE s.enabled AND n.ts > now() - interval '1 hour'"):
        for sh in r["data"] if isinstance(r["data"], list) else []:
            try:
                used, free = float(sh.get("used") or 0), float(sh.get("free") or 0)
            except (TypeError, ValueError, AttributeError):
                continue
            if used > 0 and free > 0:
                rows.append(("unraid_share_used_pct", f"{r['id']}:{sh.get('name')}", round(used / (used + free) * 100, 3)))
    await db.add_metrics(rows)
    # the first run takes over the whole history, later ones the last two days
    first = not await pool.fetchval("SELECT EXISTS (SELECT 1 FROM capacity_daily)")
    metrics = {m: k for k, (_, m) in KINDS.items() if m} | {"db_size_bytes": "database"}
    await pool.execute(
        "INSERT INTO capacity_daily (kind, key, day, used) SELECT k.kind, m.labels, (m.ts AT TIME ZONE 'UTC')::date, avg(m.value) "
        "FROM metrics m JOIN unnest($1::text[], $2::text[]) k(name, kind) ON k.name = m.name "
        "WHERE m.ts >= date_trunc('day', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' - make_interval(days => $3) "
        "GROUP BY 1, 2, 3 ON CONFLICT (kind, key, day) DO UPDATE SET used = EXCLUDED.used",
        list(metrics), list(metrics.values()), 400 if first else 1)
    await pool.execute(
        "INSERT INTO capacity_daily (kind, key, day, used) SELECT DISTINCT ON (repo, d) 'repositories', repo, "
        "(started AT TIME ZONE 'UTC')::date d, (data->'stats'->>'total_size')::float8 FROM backup_runs WHERE kind = 'stats' "
        "AND status = 'success' AND repo <> '' AND data->'stats'->>'total_size' IS NOT NULL AND started > now() - make_interval(days => $1) "
        "ORDER BY repo, d, started DESC ON CONFLICT (kind, key, day) DO UPDATE SET used = EXCLUDED.used", 400 if first else 3)
    await pool.execute("DELETE FROM capacity_daily WHERE day < current_date - 400")


async def items(s: Settings) -> list[dict[str, Any]]:
    """Everything that can fill up, with its trend; the most urgent first."""
    pool = db.pool()
    servers = {str(r["id"]): r["name"] for r in await pool.fetch("SELECT id, name FROM unraid_servers")}
    limits = capacity_limits(s.capacity_limits)
    ignore = {x.lower() for x in lines(s.capacity_ignore)}
    alerting = set(lines(s.capacity_alert_kinds))
    today = datetime.now(timezone.utc).date()
    series: dict[tuple[str, str], list[tuple[date, float]]] = {}
    for r in await pool.fetch("SELECT kind, key, day, used FROM capacity_daily WHERE day > $1 ORDER BY kind, key, day",
                              today - timedelta(days=max(2, s.capacity_history_days))):
        series.setdefault((r["kind"], r["key"]), []).append((r["day"], r["used"]))
    pools = {k for kind, k in series if kind == "pools"}
    out = []
    for (kind, key), pts in series.items():
        # gone (a removed disk), or a pool of one disk that is listed as the pool already
        if kind not in KINDS or pts[-1][0] < today - timedelta(days=8 if kind == "repositories" else 3) or kind == "disks" and key in pools:
            continue
        sid, _, rest = key.partition(":")
        name = f"{servers.get(sid, f'server {sid}')}: {rest}" if kind in ("pools", "disks", "shares") else \
            "Database" if kind == "database" else key
        pct = KINDS[kind][1] is not None
        total = 100.0 if pct else limits.get("database" if kind == "database" else key.lower())
        f = forecast([(d.toordinal(), v) for d, v in pts], pts[-1][1], total, s.capacity_min_days)
        out.append({"kind": kind, "kind_label": KINDS[kind][0], "key": key, "name": name, "unit": "%" if pct else "bytes",
                    "used": pts[-1][1], "total": total, "used_pct": round(pts[-1][1] / total * 100, 1) if total else None,
                    "days": len(pts), **f, "full_on": (today + timedelta(days=int(f["eta_days"]))).isoformat()
                    if f["eta_days"] is not None and f["eta_days"] < 3650 else None,
                    "ignored": name.lower() in ignore or key.lower() in ignore or rest.lower() in ignore and bool(rest),
                    "alerts": kind in alerting, "points": [[d.isoformat(), round(v, 3)] for d, v in pts]})
    return sorted(out, key=lambda i: (i["eta_days"] is None, i["eta_days"] or 0, -(i["used_pct"] or 0)))


async def run_once(s: Settings) -> dict[str, Any]:
    from .detections import close_alerts, raise_alert
    await collect()
    keep, soon = set(), 0
    for i in await items(s):
        fp, eta = f"capacity:{i['kind']}:{i['key']}", i["eta_days"]
        if i["ignored"] or not i["alerts"] or eta is None:
            continue
        if eta > s.capacity_warn_days:
            if eta <= s.capacity_warn_days * 1.25:
                keep.add(fp)  # just past the limit: an open alert stays, so it does not flap
            continue
        keep.add(fp)
        soon += 1
        full = i["status"] == "full"
        title = f"{i['name']} is full" if full else f"{i['name']} is full in about {max(1, round(eta))} day{'s' if round(eta) > 1 else ''}"
        growth = "" if full else f" It grows by {_amount(i['per_day'], i)} a day (trend of the last {i['days']} days); at that rate it " \
                                 f"is full around {i['full_on']}."
        used = f"{i['kind_label']}: {i['used_pct']}% used."
        await raise_alert("capacity_forecast", "high" if eta <= s.capacity_urgent_days else "medium", title, fp,
                          f"{used}{growth} Free some space or add capacity; the alert closes by itself when the trend changes.",
                          mode="max", data={"kind": i["kind"], "key": i["key"]})
    gone = [r["fingerprint"] for r in await db.pool().fetch(
        "SELECT fingerprint FROM alerts WHERE rule = 'capacity_forecast' AND status <> 'closed'") if r["fingerprint"] not in keep]
    if gone:
        await close_alerts("capacity_forecast", gone, "it is no longer about to fill up")
    return {"soon": soon}


def _amount(v: float, item: dict[str, Any]) -> str:
    if item["unit"] == "%":
        return f"{v:.2f}%"
    return f"{v / 1e9:.2f} GB" if v >= 1e8 else f"{v / 1e6:.1f} MB"
