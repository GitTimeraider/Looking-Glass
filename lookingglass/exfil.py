"""Upload volume per device: far more data sent than the device normally sends (possible data theft, or a backup you
did not know about).

The firewall log has no byte counts, so the numbers come from UniFi's per-client traffic counters (needs the UniFi
integration with a local account - the API-key-only mode has no counters). Every few minutes the growth of each
client's counter is added to its current hour (table device_traffic). A device alerts when its upload of the last
window is N times its own normal for that window, or above a fixed amount - with global defaults under Settings ›
Upload volume and its own values / silent / off per device (Devices › a device › settings › Upload volume).
"""
from __future__ import annotations

import logging
import statistics
import time
from datetime import datetime, timedelta, timezone
from typing import Any

from . import db
from .config import Settings
from .feature_config import device_matcher

log = logging.getLogger(__name__)
MB = 1_000_000
# one sample can never be more than this (a 10 Gbit/s link for an hour): anything above is a counter glitch
MAX_STEP = 4_500_000_000_000


def delta(prev: float | None, cur: float | None) -> int:
    """Growth of a cumulative counter; a counter that went down was reset (the client reconnected): count from 0."""
    if cur is None or prev is None:
        return 0
    d = cur - prev if cur >= prev else cur
    return int(d) if 0 <= d <= MAX_STEP else 0


def normal(hourly: dict[datetime, int], now: datetime, window_h: int, days: int) -> tuple[float | None, int]:
    """The device's normal upload for a window of ``window_h`` hours: the median of the same window ending 1, 2, …
    ``days`` days ago. Returns (median or None, how many of those windows had data)."""
    sums = []
    for d in range(1, days + 1):
        end = now - timedelta(days=d)
        start = end - timedelta(hours=window_h)
        vals = [v for h, v in hourly.items() if start < h <= end]
        if vals:
            sums.append(sum(vals))
    return (statistics.median(sums) if sums else None), len(sums)


def verdict(window: int, hour: int, base: float | None, base_days: int, *, factor: int, min_mb: int, abs_mb: int,
            hour_mb: int, min_days: int) -> list[str]:
    """Why this upload stands out (empty = it does not)."""
    why = []
    if abs_mb and window > abs_mb * MB:
        why.append(f"more than the fixed limit of {abs_mb:,} MB")
    if hour_mb and hour > hour_mb * MB:
        why.append(f"{hour / MB:,.0f} MB in one hour (limit {hour_mb:,} MB)")
    if factor and base is not None and base_days >= min_days and window >= min_mb * MB and window > max(base, MB) * factor:
        why.append(f"{window / max(base, MB):,.1f}× its normal {base / MB:,.0f} MB (alert from {factor}×)")
    return why


class UploadWatch:
    def __init__(self, settings: Settings) -> None:
        self.s = settings

    async def sample(self) -> int:
        """Add the growth of every UniFi client counter to the current hour."""
        s, pool = self.s, db.pool()
        clients = await db.get_snapshot("unifi:clients") or []
        prev = await db.kv_get("exfil:counters", {}) or {}
        up_key = s.exfil_unifi_counter if s.exfil_unifi_counter in ("rx_bytes", "tx_bytes") else "rx_bytes"
        down_key = "tx_bytes" if up_key == "rx_bytes" else "rx_bytes"
        cur: dict[str, list[float]] = {}
        rows = []
        now = time.time()
        for c in clients:
            mac = (c.get("mac") or "").lower()
            if not mac or c.get(up_key) is None:
                continue
            up, down = float(c.get(up_key) or 0), float(c.get(down_key) or 0)
            cur[mac] = [up, down, now]
            p = prev.get(mac)
            if p and now - float(p[2]) < 3600:  # an older sample would smear hours of traffic into this one
                du, dd = delta(p[0], up), delta(p[1], down)
                if du or dd:
                    rows.append((mac, du, dd))
        if rows:
            await pool.executemany(
                "INSERT INTO device_traffic (key, hour, up, down) VALUES ($1, date_trunc('hour', now()), $2, $3) "
                "ON CONFLICT (key, hour) DO UPDATE SET up = device_traffic.up + EXCLUDED.up, down = device_traffic.down + EXCLUDED.down",
                rows)
        # clients not in this snapshot keep their last counter for an hour (a short roam / reconnect)
        for mac, p in prev.items():
            if mac not in cur and now - float(p[2]) < 3600:
                cur[mac] = p
        await db.kv_set("exfil:counters", cur)
        return len(rows)

    async def evaluate(self) -> int:
        from .behavior import device_limits, limit
        from .detections import raise_alert
        s, pool = self.s, db.pool()
        window_h = max(1, s.exfil_window_hours)
        now = datetime.now(timezone.utc)
        rows = await pool.fetch(
            "SELECT key, hour, up FROM device_traffic WHERE hour > now() - make_interval(days => $1) AND key IN "
            "(SELECT key FROM device_traffic WHERE hour > now() - make_interval(hours => $2) GROUP BY key HAVING sum(up) > $3)",
            s.exfil_baseline_days + 1 + window_h // 24, window_h, 10 * MB)
        per: dict[str, dict[datetime, int]] = {}
        for r in rows:
            per.setdefault(r["key"], {})[r["hour"]] = int(r["up"])
        if not per:
            return 0
        devs = {r["mac"]: dict(r) for r in await pool.fetch(
            "SELECT mac, host(ip) ip, hostname, tags, (SELECT array_agg(DISTINCT host(x)) FROM unnest(coalesce(ips, '{}'::inet[]) || ip) x "
            "WHERE x IS NOT NULL) ips FROM devices WHERE mac = ANY($1::text[])", list(per))}
        limits = await device_limits()
        ignored = device_matcher(s.exfil_ignore)
        raised = 0
        for mac, hourly in per.items():
            dev = devs.get(mac) or {"mac": mac, "ip": None, "hostname": None, "tags": [], "ips": []}
            if ignored(dev.get("ips") or [], mac, dev.get("tags") or []):
                continue
            mode = limit(limits, mac, dev.get("ip"), "upload", "alert")
            if mode == "off":
                continue
            window = sum(v for h, v in hourly.items() if h > now - timedelta(hours=window_h))
            hour = max((v for h, v in hourly.items() if h > now - timedelta(hours=2)), default=0)
            base, base_days = normal(hourly, now, window_h, s.exfil_baseline_days)
            why = verdict(window, hour, base, base_days,
                          factor=int(limit(limits, mac, dev.get("ip"), "upload_factor", s.exfil_factor)),
                          min_mb=int(limit(limits, mac, dev.get("ip"), "upload_min_mb", s.exfil_min_mb)),
                          abs_mb=int(limit(limits, mac, dev.get("ip"), "upload_abs_mb", s.exfil_abs_mb)),
                          hour_mb=s.exfil_hour_mb, min_days=s.exfil_min_days)
            if not why:
                continue
            name = dev.get("hostname") or dev.get("ip") or mac
            sev = s.exfil_severity
            others = await pool.fetchval(
                "SELECT count(*) FROM alerts WHERE status = 'open' AND rule <> 'upload_volume' AND src_ip = ANY($1::inet[]) "
                "AND last_seen > now() - interval '24 hours'", dev.get("ips") or []) if dev.get("ips") else 0
            if others:
                order = ("info", "low", "medium", "high", "critical")
                sev = order[min(order.index(sev) + 1, 3)] if sev in order else sev
            top = ""
            if dev.get("ips"):
                dest = await pool.fetch(
                    "SELECT host(dst_ip) ip, max(dst_country) c, count(*) n FROM events WHERE src_ip = ANY($1::inet[]) AND "
                    "ts > now() - make_interval(hours => $2) AND dst_ip IS NOT NULL AND action IS DISTINCT FROM 'block' "
                    "GROUP BY dst_ip ORDER BY n DESC LIMIT 5", dev["ips"], window_h)
                if dest:
                    top = ("\n\nMost contacted in that time (by connections - the firewall log has no sizes): " +
                           ", ".join(f"{d['ip']}{' ' + d['c'] if d['c'] else ''} ({d['n']})" for d in dest) + ".")
            await raise_alert(
                "upload_volume", sev, f"{name} uploaded {window / MB:,.0f} MB in {window_h} hours", f"{mac}:{now:%Y-%m-%d}",
                "; ".join(why).capitalize() + "." + (f" {others} other open alert(s) about this device." if others else "") + top +
                "\n\nA cloud backup, a sync or an upload you started explains it; otherwise look at what the device talks to "
                "(its device page). Expected for this device? Devices › the device › settings › Upload volume: own limits, "
                "silent or off.",
                src_ip=dev.get("ip"), data={"mac": mac, "upload_mb": round(window / MB), "normal_mb": round(base / MB) if base else None,
                                            "window_hours": window_h}, mode="max", silent=mode == "silent")
            raised += 1
        return raised

    async def run_once(self) -> dict[str, Any]:
        sampled = await self.sample()
        raised = await self.evaluate()
        await db.pool().execute("DELETE FROM device_traffic WHERE hour < now() - make_interval(days => $1)", self.s.exfil_keep_days)
        return {"clients": sampled, "alerts": raised}
