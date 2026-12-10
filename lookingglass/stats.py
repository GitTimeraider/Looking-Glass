"""Key figures per month (Reports › Statistics), the comparison with the period before in reports, and the year in
review.

Events are deleted after the retention period; the handful of numbers kept here per month (table stats_monthly) are
not, so a trend over years stays possible. Every few hours the running month is counted again, and the month before
once more during the first days of a new month (late data, alerts that were still open).

Where the numbers come from: the hourly event counts (event_rollup - the same numbers as the dashboards), the alerts,
devices, backup runs, speed tests, blocks and AI usage tables.
"""
from __future__ import annotations

import asyncio
import logging
from datetime import date, datetime, timedelta, timezone
from typing import Any
from zoneinfo import ZoneInfo

from . import db

log = logging.getLogger(__name__)

KEY = "summary"
SEVERITIES = ("critical", "high", "medium", "low", "info")
# the figures of a month that are plain numbers: key -> (label, fmt). Order = the order on the Statistics page
FIGURES: dict[str, tuple[str, str]] = {
    "events": ("Events", "num"), "fw_block": ("Firewall blocked", "num"), "fw_pass": ("Firewall passed (logged)", "num"),
    "dns_queries": ("DNS queries", "num"), "dns_blocked": ("DNS blocked", "num"), "web_requests": ("Web requests", "num"),
    "ids_alerts": ("IDS detections", "num"), "alerts_new": ("New alerts", "num"),
    "alerts_high": ("Critical/high alerts", "num"), "new_devices": ("New devices", "num"),
    "blocks": ("Addresses blocked by Looking Glass", "num"), "backups_ok": ("Successful backups", "num"),
    "backups_failed": ("Failed backups", "num"), "speed_down": ("Download (avg Mbit/s)", "num"),
    "speed_up": ("Upload (avg Mbit/s)", "num"), "ai_cost": ("AI cost", "num"),
}
MONTH_NAMES = ("January", "February", "March", "April", "May", "June", "July", "August", "September", "October",
               "November", "December")


def zone(name: str | None) -> Any:
    try:
        return ZoneInfo(name or "UTC")
    except Exception:  # noqa: BLE001
        return timezone.utc


def month_bounds(month: date, tz: Any) -> tuple[datetime, datetime]:
    """[start, end) of the month in the given time zone."""
    start = datetime(month.year, month.month, 1, tzinfo=tz)
    end = datetime(month.year + (month.month == 12), month.month % 12 + 1, 1, tzinfo=tz)
    return start, end


def prev_month(month: date) -> date:
    return date(month.year - (month.month == 1), (month.month - 2) % 12 + 1, 1)


async def figures(start: datetime, end: datetime, top: int = 10) -> dict[str, Any]:
    """Everything counted between two moments."""
    pool = db.pool()
    by = await pool.fetch("SELECT source, action, sum(n)::bigint n FROM event_rollup WHERE bucket >= $1 AND bucket < $2 "
                          "GROUP BY 1, 2", start, end)
    by_source: dict[str, int] = {}
    fw: dict[str, int] = {}
    dns_blocked = ids = 0
    for r in by:
        by_source[r["source"]] = by_source.get(r["source"], 0) + r["n"]
        if r["source"] == "firewall":
            fw[r["action"]] = fw.get(r["action"], 0) + r["n"]
        if r["source"] == "unbound" and r["action"] in ("block", "drop"):
            dns_blocked += r["n"]
        if r["source"] == "suricata" and r["action"] in ("alert", "drop", "blocked", "reject"):
            ids += r["n"]
    countries = await pool.fetch(
        "SELECT src_country country, sum(n)::bigint n FROM event_rollup WHERE bucket >= $1 AND bucket < $2 AND action = 'block' "
        "AND src_country <> '' GROUP BY 1 ORDER BY 2 DESC LIMIT $3", start, end, top)
    ports = await pool.fetch(
        "SELECT dst_port port, sum(n)::bigint n FROM event_rollup WHERE bucket >= $1 AND bucket < $2 AND source = 'firewall' "
        "AND action = 'block' AND dst_port > 0 GROUP BY 1 ORDER BY 2 DESC LIMIT $3", start, end, top)
    sev = {r["severity"]: r["n"] for r in await pool.fetch(
        "SELECT severity, count(*) n FROM alerts WHERE created_at >= $1 AND created_at < $2 GROUP BY 1", start, end)}
    rules = await pool.fetch("SELECT rule, count(*) n FROM alerts WHERE created_at >= $1 AND created_at < $2 GROUP BY 1 "
                             "ORDER BY 2 DESC LIMIT $3", start, end, top)
    backups = await pool.fetchrow(
        "SELECT count(*) FILTER (WHERE status IN ('success', 'warning')) ok, count(*) FILTER (WHERE status = 'error') failed "
        "FROM backup_runs WHERE kind = 'backup' AND started >= $1 AND started < $2", start, end)
    speed = await pool.fetchrow("SELECT avg(down_mbps) down, avg(up_mbps) up, count(*) n FROM speedtest_results "
                                "WHERE error IS NULL AND ts >= $1 AND ts < $2", start, end)
    return {
        "events": sum(by_source.values()), "by_source": by_source,
        "fw_block": fw.get("block", 0), "fw_pass": fw.get("pass", 0),
        "dns_queries": by_source.get("unbound", 0), "dns_blocked": dns_blocked,
        "web_requests": by_source.get("nginx", 0), "ids_alerts": ids,
        "alerts": {s: sev.get(s, 0) for s in SEVERITIES}, "alerts_new": sum(sev.values()),
        "alerts_high": sev.get("critical", 0) + sev.get("high", 0),
        "top_rules": [[r["rule"], r["n"]] for r in rules],
        "top_countries": [[r["country"], r["n"]] for r in countries],
        "top_ports": [[r["port"], r["n"]] for r in ports],
        "new_devices": await pool.fetchval("SELECT count(*) FROM devices WHERE first_seen >= $1 AND first_seen < $2", start, end),
        "blocks": await pool.fetchval("SELECT count(*) FROM blocks WHERE created_at >= $1 AND created_at < $2", start, end),
        "backups_ok": backups["ok"], "backups_failed": backups["failed"],
        "speed_down": round(speed["down"], 1) if speed["down"] is not None else None,
        "speed_up": round(speed["up"], 1) if speed["up"] is not None else None, "speed_tests": speed["n"],
        "ai_cost": round(await pool.fetchval("SELECT coalesce(sum(cost), 0) FROM ai_usage WHERE ts >= $1 AND ts < $2",
                                             start, end) or 0, 4),
    }


async def store_month(month: date, tz: Any) -> dict[str, Any]:
    start, end = month_bounds(month, tz)
    value = await figures(start, end)
    await db.pool().execute(
        "INSERT INTO stats_monthly (month, key, value) VALUES ($1, $2, $3) ON CONFLICT (month, key) DO UPDATE "
        "SET value = EXCLUDED.value, updated = now()", month, KEY, value)
    return value


async def refresh(settings: Any, today: date | None = None) -> list[date]:
    """Count the running month again, the month before while it is still fresh (or missing), and - the first time -
    every older month the hourly counts still cover. Then drop what is older than the keep setting."""
    tz = zone(getattr(settings, "timezone", None))
    today = today or datetime.now(tz).date()
    this = date(today.year, today.month, 1)
    pool = db.pool()
    have = {r["month"] for r in await pool.fetch("SELECT month FROM stats_monthly WHERE key = $1", KEY)}
    todo = [this]
    before = prev_month(this)
    if today.day <= 3 or before not in have:
        todo.append(before)
    oldest = await pool.fetchval("SELECT min(bucket) FROM event_rollup")
    if oldest:
        m = prev_month(before)
        first = date(oldest.astimezone(tz).year, oldest.astimezone(tz).month, 1)
        while m >= first and len(todo) < 40:
            if m not in have:
                todo.append(m)
            m = prev_month(m)
    for m in todo:
        await store_month(m, tz)
    keep = max(1, int(getattr(settings, "report_stats_keep_years", 5) or 5))
    await pool.execute("DELETE FROM stats_monthly WHERE month < $1", date(this.year - keep, this.month, 1))
    return todo


async def months(limit: int = 60) -> list[dict[str, Any]]:
    """Stored months, oldest first: [{month: 'YYYY-MM', ...figures}]."""
    rows = await db.pool().fetch("SELECT month, value, updated FROM stats_monthly WHERE key = $1 ORDER BY month DESC LIMIT $2",
                                 KEY, limit)
    return [{"month": r["month"].strftime("%Y-%m"), "updated": r["updated"].isoformat(), **(r["value"] or {})} for r in reversed(rows)]


# ------------------------------------------------ compare with before ---
async def previous(hours: float) -> dict[str, Any] | None:
    """The same figures for the ``hours`` before the report's period, or None when the hourly counts do not reach back
    that far (a new installation, or a retention shorter than twice the period)."""
    now = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
    start, end = now - timedelta(hours=2 * hours), now - timedelta(hours=hours)
    oldest = await db.pool().fetchval("SELECT min(bucket) FROM event_rollup")
    if not oldest or oldest > start + timedelta(hours=1):
        return None
    f = await figures(start, end, top=0)
    return {"totals": f["by_source"], "firewall_actions": {"block": f["fw_block"], "pass": f["fw_pass"]},
            "alerts_new": f["alerts_new"], "from": start.isoformat(), "to": end.isoformat()}


async def add_comparison(data: dict[str, Any], hours: float, settings: Any) -> None:
    """Settings › Reports › Compare with the period before: reports of 7 days and longer get ``previous`` (and the
    number of alerts that are new in the period, to compare like with like)."""
    if not getattr(settings, "report_compare", True) or hours < 168:
        return
    try:
        prev = await previous(hours)
        if prev:
            data["previous"] = prev
            data["alerts_new"] = await db.pool().fetchval(
                "SELECT count(*) FROM alerts WHERE created_at > now() - make_interval(secs => $1)", float(hours) * 3600)
    except Exception:  # noqa: BLE001 - the report is fine without it
        log.exception("comparing with the period before failed")


# ------------------------------------------------------ year in review ---
def _merge_top(rows: list[dict[str, Any]], key: str, top: int = 15) -> list[tuple[Any, int]]:
    total: dict[Any, int] = {}
    for r in rows:
        for name, n in r.get(key) or []:
            total[name] = total.get(name, 0) + (n or 0)
    return sorted(total.items(), key=lambda kv: -kv[1])[:top]


def year_data(year: int, rows: list[dict[str, Any]], before: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """The year in review from that year's months (``rows``, as months() returns them) - "sections" layout."""
    from .report_layout import _cols

    def total(rs: list[dict[str, Any]], key: str) -> float:
        return sum((r.get(key) or 0) for r in rs)

    def avg(rs: list[dict[str, Any]], key: str) -> float | None:
        vals = [r[key] for r in rs if r.get(key) is not None]
        return round(sum(vals) / len(vals), 1) if vals else None
    had_before = bool(before)
    kpis = []
    for key in ("events", "fw_block", "dns_queries", "dns_blocked", "ids_alerts", "alerts_new", "alerts_high", "new_devices",
                "blocks", "backups_ok", "backups_failed"):
        kpis.append({"l": FIGURES[key][0], "v": total(rows, key), "prev": total(before or [], key) if had_before else None})
    for key in ("speed_down", "speed_up"):
        if (v := avg(rows, key)) is not None:
            kpis.append({"l": FIGURES[key][0], "v": v, "prev": avg(before or [], key) if had_before else None})
    if (cost := total(rows, "ai_cost")):
        kpis.append({"l": "AI cost", "v": round(cost, 2), "prev": None})
    monthly = [{"month": MONTH_NAMES[int(r["month"][5:7]) - 1], **{k: r.get(k) for k in FIGURES}} for r in rows]
    sev_rows = [{"month": MONTH_NAMES[int(r["month"][5:7]) - 1], **(r.get("alerts") or {})} for r in rows]
    busiest = max(rows, key=lambda r: r.get("events") or 0, default=None)
    noisiest = max(rows, key=lambda r: r.get("alerts_new") or 0, default=None)
    notes = []
    if busiest and busiest.get("events"):
        notes.append(f"Busiest month: {MONTH_NAMES[int(busiest['month'][5:7]) - 1]} with {busiest['events']:,} events.")
    if noisiest and noisiest.get("alerts_new"):
        notes.append(f"Most alerts: {MONTH_NAMES[int(noisiest['month'][5:7]) - 1]} with {noisiest['alerts_new']:,} new alerts.")
    if len(rows) < 12:
        notes.append(f"Figures exist for {len(rows)} of the 12 months (Looking Glass keeps them from the month it first ran).")
    sev_total = {s: int(sum(((r.get("alerts") or {}).get(s) or 0) for r in rows)) for s in SEVERITIES}
    sections = [
        {"title": "The year in short", "cols": [], "rows": [], "text": " ".join(notes) or "No figures for this year."},
        {"title": "Month by month", "rows": monthly,
         "cols": _cols("month:Month", "events:Events:n", "fw_block:FW blocked:n", "dns_blocked:DNS blocked:n",
                       "ids_alerts:IDS:n", "alerts_new:New alerts:n", "alerts_high:Crit/high:n", "new_devices:New devices:n")},
        {"title": "Alerts per month by severity", "rows": sev_rows,
         "cols": _cols("month:Month", "critical:Critical:n", "high:High:n", "medium:Medium:n", "low:Low:n", "info:Info:n")},
        {"title": "Detections that fired most", "rows": [{"rule": k, "n": n} for k, n in _merge_top(rows, "top_rules")],
         "cols": _cols("rule:Detection", "n:Alerts:n")},
        {"title": "Countries blocked most", "rows": [{"country": k, "n": n} for k, n in _merge_top(rows, "top_countries")],
         "cols": _cols("country:Country:country", "n:Blocked:n")},
        {"title": "Ports blocked most (firewall)", "rows": [{"port": k, "n": n} for k, n in _merge_top(rows, "top_ports")],
         "cols": _cols("port:Port", "n:Blocked:n")},
        {"title": "Backups, line speed and AI per month", "rows": monthly,
         "cols": _cols("month:Month", "backups_ok:Backups ok:n", "backups_failed:Failed:n", "speed_down:Down Mbit/s:n",
                       "speed_up:Up Mbit/s:n", "blocks:Blocks:n", "ai_cost:AI cost:n")},
    ]
    return {"layout": "sections", "hours": 8760, "year": year, "subtitle": f"Year in review {year}", "kpis": kpis,
            "sections": sections, "alerts": [],
            "alerts_by_severity": [{"severity": s, "n": n} for s, n in sev_total.items() if n],
            "firewall_actions": [{"action": "block", "n": int(total(rows, "fw_block"))}]}


async def create_year_review(year: int) -> int | None:
    """Store the year in review of ``year`` as a report; None when there are no figures for it."""
    all_rows = await months(400)
    rows = [r for r in all_rows if r["month"].startswith(f"{year}-")]
    if not rows:
        return None
    before = [r for r in all_rows if r["month"].startswith(f"{year - 1}-")]
    data = year_data(year, rows, before)
    return await db.pool().fetchval(
        "INSERT INTO reports (period_h, title, data, kind, scope) VALUES (8760, $1, $2, 'year', $3) RETURNING id",
        f"Year in review {year}", data, {"year": year})


async def loop(settings: Any, analyst: Any = None) -> None:
    """Every 6 hours: the monthly figures; in January (from the 2nd): last year's review, once, mailed to the report
    recipients when set."""
    await asyncio.sleep(90)
    while True:
        try:
            await refresh(settings)
            tz = zone(settings.timezone)
            today = datetime.now(tz).date()
            if settings.report_year_review and today.month == 1 and today.day >= 2:
                year = today.year - 1
                if await db.kv_get("year_review") != year:
                    await db.kv_set("year_review", year)
                    rid = await create_year_review(year)
                    if rid:
                        log.info("year in review %s written (report #%s)", year, rid)
                        if settings.report_mail_to and settings.smtp_enabled:
                            from . import notify, scoped_reports
                            from .reports import report_mail
                            subject, text, body = await report_mail(rid, settings.mail_link_url or settings.public_url)
                            await notify.send(settings, notify.recipients(settings.report_mail_to), subject, text, body,
                                              attachments=await scoped_reports.attachment(rid, settings))
        except Exception:  # noqa: BLE001
            log.exception("monthly statistics failed")
        await asyncio.sleep(6 * 3600)
