"""API of the world map."""
from __future__ import annotations

from fastapi import FastAPI, HTTPException, Query

from .. import db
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
