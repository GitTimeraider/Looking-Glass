"""API of the PDF export, the reports for a device / network / tag, the monthly statistics with the year in review,
and the configuration export / import."""
from __future__ import annotations

import asyncio
import json
from datetime import datetime

from fastapi import Body, FastAPI, HTTPException, Request
from fastapi.responses import Response

from .. import db, feature_config, pdf, scoped_reports, stats, transfer
from ..config import Settings
from ..reports import run_ai_summary


def register(app: FastAPI, settings: Settings, analyst, background) -> None:
    # ------------------------------------------------------------------ PDF ---
    @app.get("/api/reports/{report_id}/pdf")
    async def report_pdf(report_id: int):
        row = await db.pool().fetchrow("SELECT * FROM reports WHERE id = $1", report_id)
        if not row:
            raise HTTPException(404, "no such report")
        rep = dict(row)
        try:
            content = await asyncio.to_thread(pdf.render, rep, settings)
        except Exception as exc:  # noqa: BLE001 - e.g. a font file that is not a font
            raise HTTPException(500, f"The PDF could not be made: {exc}") from exc
        return Response(content, media_type="application/pdf",
                        headers={"Content-Disposition": f'attachment; filename="{pdf.filename(rep)}"'})

    # ------------------------------------------------- device / network / tag ---
    @app.get("/api/scoped-reports/options")
    async def scoped_options():
        """What the Reports page offers under "For": the tags and interfaces in use, and the scheduled ones."""
        pool = db.pool()
        tags = [r["t"] for r in await pool.fetch("SELECT DISTINCT unnest(tags) t FROM devices ORDER BY 1")]
        ifaces = [r["interface"] for r in await pool.fetch(
            "SELECT DISTINCT interface FROM devices WHERE coalesce(interface, '') <> '' ORDER BY 1")]
        try:
            scheduled = feature_config.parse_report_scopes(settings.report_scopes)
        except ValueError:
            scheduled = []
        for s in scheduled:
            s["last"] = await db.kv_get(f"scope_report:{s['name']}")
        return {"tags": tags, "interfaces": ifaces, "scheduled": scheduled, "hour": settings.ai_daily_report_hour}

    @app.post("/api/scoped-reports")
    async def scoped_create(payload: dict = Body(...)):
        try:
            scope = scoped_reports.clean_scope(payload.get("scope"))
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        hours = int(payload.get("hours", 168))
        if hours <= 0 or hours > 24 * 90:
            raise HTTPException(400, "hours out of range")
        ai = bool(payload.get("ai") and settings.ai_enabled)
        rid = await scoped_reports.create(scope, hours, ai_state="running" if ai else None)
        if ai:
            background(run_ai_summary(analyst, rid))
        return {"id": rid}

    # ---------------------------------------------------------- statistics ---
    @app.get("/api/stats")
    async def stats_data():
        rows = await stats.months(240)
        years = sorted({int(r["month"][:4]) for r in rows}, reverse=True)
        reviews = await db.pool().fetch(
            "SELECT id, title, created_at, (scope->>'year')::int AS year FROM reports WHERE kind = 'year' ORDER BY id DESC LIMIT 50")
        return {"months": rows, "figures": [{"key": k, "label": v[0]} for k, v in stats.FIGURES.items()],
                "years": years, "reviews": db.records(reviews), "this_month": datetime.now(stats.zone(settings.timezone)).strftime("%Y-%m"),
                "auto_review": settings.report_year_review, "keep_years": settings.report_stats_keep_years}

    @app.post("/api/stats/refresh")
    async def stats_refresh():
        done = await stats.refresh(settings)
        return {"ok": True, "months": [m.strftime("%Y-%m") for m in done]}

    @app.post("/api/stats/year")
    async def stats_year(payload: dict = Body(...)):
        try:
            year = int(payload.get("year"))
        except (TypeError, ValueError) as exc:
            raise HTTPException(400, "year: a number") from exc
        rid = await stats.create_year_review(year)
        if not rid:
            raise HTTPException(400, f"There are no monthly figures for {year}.")
        if payload.get("ai") and settings.ai_enabled:
            await db.pool().execute("UPDATE reports SET ai_state = 'running' WHERE id = $1", rid)
            background(run_ai_summary(analyst, rid))
        return {"id": rid}

    # ---------------------------------------------- configuration transfer ---
    @app.get("/api/transfer/sections")
    async def transfer_sections():
        pool = db.pool()
        counts = {name: await pool.fetchval(f"SELECT count(*) FROM {table}") for name, (table, _) in transfer.TABLES.items()}
        return {"sections": [{"key": k, "label": v, "default": k in transfer.DEFAULT_EXPORT, "count": counts.get(k)}
                             for k, v in transfer.SECTIONS.items()]}

    @app.post("/api/transfer/export")
    async def transfer_export(request: Request, payload: dict = Body(default={})):
        sections = [str(s) for s in payload.get("sections") or transfer.DEFAULT_EXPORT]
        doc = await transfer.export(settings, sections)
        request.state.audit = {"sections": sorted(doc["sections"])}  # which parts - never the content
        name = f"looking-glass-config-{datetime.now().strftime('%Y%m%d-%H%M')}.json"
        return Response(json.dumps(db.jsonable(doc), indent=2, ensure_ascii=False), media_type="application/json",
                        headers={"Content-Disposition": f'attachment; filename="{name}"'})

    def _args(payload: dict) -> tuple:
        doc = payload.get("doc")
        if isinstance(doc, str):
            try:
                doc = json.loads(doc)
            except ValueError as exc:
                raise HTTPException(400, f"The file is not valid JSON: {exc}") from exc
        sections = payload.get("sections")
        return doc, [str(s) for s in sections] if isinstance(sections, list) else None, str(payload.get("mode") or "merge")

    @app.post("/api/transfer/preview")
    async def transfer_preview(payload: dict = Body(...)):
        try:
            plan = await transfer.plan(settings, *_args(payload))
        except transfer.TransferError as exc:
            raise HTTPException(400, str(exc)) from exc
        plan.pop("_apply", None)
        return plan

    @app.post("/api/transfer/import")
    async def transfer_import(request: Request, payload: dict = Body(...)):
        try:
            done = await transfer.apply(settings, *_args(payload))
        except transfer.TransferError as exc:
            request.state.audit = {"error": str(exc)[:300]}
            raise HTTPException(400, str(exc)) from exc
        request.state.audit = {"written": done["written"], "mode": done["mode"]}
        return done
