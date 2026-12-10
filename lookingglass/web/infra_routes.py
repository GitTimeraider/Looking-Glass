"""API of the speed test (Infrastructure › Speed test), the network map and the world map."""
from __future__ import annotations

import time

from fastapi import FastAPI, HTTPException, Query

from .. import db, netmap, speedtest
from ..config import Settings
from ..feature_config import lines

GEO_VIEWS = {
    # view -> (column with the country, SQL condition on events, whether the hourly counts can answer it)
    "blocked inbound": ("src_country", "direction = 'in' AND action IN ('block', 'drop', 'ban', 'reject')", True),
    "allowed inbound": ("src_country", "direction = 'in' AND action IN ('pass', 'allow', 'accept')", True),
    "all inbound": ("src_country", "direction = 'in'", True),
    "outbound": ("dst_country", "direction = 'out'", False),
    "blocked outbound": ("dst_country", "direction = 'out' AND action IN ('block', 'drop', 'reject')", False),
    "threat detections": ("src_country", "action = 'alert'", True),
}


def register(app: FastAPI, settings: Settings) -> None:
    # ------------------------------------------------------------ speed test ---
    @app.get("/api/speedtest")
    async def speedtest_data(days: int = Query(30, ge=1, le=3650)):
        pool = db.pool()
        rows = await pool.fetch(
            "SELECT id, ts, method, server, down_mbps, up_mbps, ping_ms, jitter_ms, bytes_used, manual, error, detail "
            "FROM speedtest_results WHERE ts > now() - make_interval(days => $1) ORDER BY ts DESC LIMIT 5000", days)
        agg = await pool.fetchrow(
            "SELECT count(*) FILTER (WHERE error IS NULL) ok, count(*) FILTER (WHERE error IS NOT NULL) failed, "
            "avg(down_mbps) down_avg, min(down_mbps) down_min, max(down_mbps) down_max, "
            "avg(up_mbps) up_avg, min(up_mbps) up_min, max(up_mbps) up_max, avg(ping_ms) ping_avg, max(ping_ms) ping_max "
            "FROM speedtest_results WHERE ts > now() - make_interval(days => $1)", days)
        by_hour = await pool.fetch(
            "SELECT extract(hour FROM ts AT TIME ZONE current_setting('TimeZone'))::int AS hour, avg(down_mbps) down, "
            "avg(up_mbps) up, count(*) n FROM speedtest_results WHERE error IS NULL AND ts > now() - make_interval(days => $1) "
            "GROUP BY 1 ORDER BY 1", days)
        cap = int(settings.speedtest_monthly_cap_gb) * 1_000_000_000
        return {
            "results": db.records(rows), "summary": db.jsonable(dict(agg)), "by_hour": db.records(by_hour),
            "expected": await speedtest.expected(settings), **await speedtest.status(settings),
            "month_bytes": await speedtest.month_bytes(), "cap_bytes": cap, "now": time.time(),
            "config": {"enabled": settings.speedtest_enabled, "method": settings.speedtest_method,
                       "interval_min": settings.speedtest_interval_min, "hours": settings.speedtest_hours,
                       "alerts": settings.speedtest_alerts, "alert_pct": settings.speedtest_alert_pct,
                       "download": lines(settings.speedtest_download_urls)[:1], "command": settings.speedtest_command
                       if settings.speedtest_method == "command" else None},
        }

    @app.post("/api/speedtest/run")
    async def speedtest_run():
        if await db.kv_get("speedtest:running"):
            raise HTTPException(409, "a speed test is running already")
        await speedtest.request()
        return {"ok": True}

    @app.delete("/api/speedtest/{rid}")
    async def speedtest_delete(rid: int):
        await db.pool().execute("DELETE FROM speedtest_results WHERE id = $1", rid)
        return {"ok": True}

    # ----------------------------------------------------------- network map ---
    @app.get("/api/netmap")
    async def netmap_data(offline: bool | None = None):
        return await netmap.build(settings, settings.netmap_show_offline if offline is None else offline)

    # ------------------------------------------------------------- world map ---
    @app.get("/api/geomap")
    async def geomap_data(view: str = "", hours: int = Query(0, ge=0, le=2160)):
        view = view if view in GEO_VIEWS else settings.geo_default_view if settings.geo_default_view in GEO_VIEWS \
            else "blocked inbound"
        hours = hours or int(settings.geo_default_hours)
        col, cond, rolled = GEO_VIEWS[view]
        ignore = [c.upper() for c in lines(settings.geo_ignore_countries)]
        pool = db.pool()
        if rolled and hours > 48:  # the hourly counts: no addresses, but fast over weeks
            rows = await pool.fetch(
                f"SELECT src_country AS cc, sum(n)::bigint AS n, NULL::bigint AS ips FROM event_rollup WHERE {cond} "
                "AND bucket > now() - make_interval(hours => $1) AND src_country <> '' AND NOT (src_country = ANY($2::text[])) "
                "GROUP BY 1 ORDER BY 2 DESC", hours, ignore)
        else:
            ip = "src_ip" if col == "src_country" else "dst_ip"
            rows = await pool.fetch(
                f"SELECT {col} AS cc, count(*) AS n, count(DISTINCT {ip}) AS ips FROM events WHERE {cond} "
                f"AND ts > now() - make_interval(hours => $1) AND {col} IS NOT NULL AND {col} <> '' "
                f"AND NOT ({col} = ANY($2::text[])) GROUP BY 1 ORDER BY 2 DESC", hours, ignore)
        out = [dict(r) for r in rows if r["cc"] and len(r["cc"]) == 2]
        return {"view": view, "views": list(GEO_VIEWS), "hours": hours, "home": str(settings.geo_home_country or "").upper(),
                "ignored": ignore, "top": int(settings.geo_top), "total": sum(r["n"] for r in out),
                "countries": db.jsonable(out), "column": col,
                "direction": "out" if col == "dst_country" else "in"}

    @app.get("/api/geomap/country")
    async def geomap_country(cc: str, view: str = "blocked inbound", hours: int = Query(24, ge=1, le=2160)):
        """The addresses and ports behind one country (raw events; at most the newest 7 days)."""
        if view not in GEO_VIEWS:
            raise HTTPException(400, "unknown view")
        col, cond, _ = GEO_VIEWS[view]
        ip = "src_ip" if col == "src_country" else "dst_ip"
        hours = min(hours, 168)
        pool = db.pool()
        ips = await pool.fetch(
            f"SELECT host({ip}) ip, count(*) n, max(ts) last FROM events WHERE {cond} AND {col} = $1 "
            f"AND ts > now() - make_interval(hours => $2) AND {ip} IS NOT NULL GROUP BY 1 ORDER BY 2 DESC LIMIT 15", cc.upper(), hours)
        ports = await pool.fetch(
            f"SELECT dst_port port, proto, count(*) n FROM events WHERE {cond} AND {col} = $1 "
            "AND ts > now() - make_interval(hours => $2) AND dst_port IS NOT NULL GROUP BY 1, 2 ORDER BY 3 DESC LIMIT 10",
            cc.upper(), hours)
        return {"cc": cc.upper(), "hours": hours, "ips": db.records(ips), "ports": db.records(ports)}
