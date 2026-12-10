"""API of the newer AI analyst features: automatic triage of alerts, proposed actions (Approve / Dismiss),
event search in plain language and the usage & cost counter."""
from __future__ import annotations

import asyncio
import logging
from typing import Any

from fastapi import Body, FastAPI, HTTPException, Query, Request

from .. import ai_actions, ai_search, ai_subscription, ai_triage, ai_usage, db
from ..config import Settings
from .auth_routes import client_ip

log = logging.getLogger(__name__)
_tasks: set[asyncio.Task] = set()


def _user(request: Request) -> str | None:
    user = getattr(request.state, "user", None)
    return user.get("username") if isinstance(user, dict) else None


def register(app: FastAPI, settings: Settings, analyst: Any) -> None:
    def need_ai() -> None:
        if not settings.ai_enabled:
            raise HTTPException(400, "AI is not configured - enter the endpoint, key and model under Settings › AI analyst")

    # ---------------------------------------------------------------- triage ---
    @app.get("/api/ai/triage")
    async def triage_state():
        return {**await ai_triage.state(settings), "ai": settings.ai_enabled}

    @app.post("/api/alerts/{aid}/triage")
    async def triage_alert(aid: int, request: Request):
        """Let the analyst look at this alert now (also when automatic triage is off, and past its limits). Runs in
        the background - an investigation takes longer than a reverse proxy waits; the Alerts page shows the verdict
        when it is there."""
        need_ai()
        row = await db.pool().fetchrow("SELECT coalesce(data ? 'triage_running', false) busy FROM alerts WHERE id = $1", aid)
        if not row:
            raise HTTPException(404, "This alert does not exist (any more).")
        if row["busy"]:
            raise HTTPException(409, "The analyst is looking at this alert already.")
        request.state.audit = {"alert": aid}
        await db.pool().execute(
            "UPDATE alerts SET data = jsonb_set(coalesce(data, '{}'::jsonb), '{triage_running}', 'true') WHERE id = $1", aid)

        async def run() -> None:
            try:
                await ai_triage.triage(analyst, settings, aid, manual=True)
            except Exception:  # noqa: BLE001
                log.exception("manual AI triage")
                await db.pool().execute("UPDATE alerts SET data = data - 'triage_running' WHERE id = $1", aid)
        task = asyncio.create_task(run())
        _tasks.add(task)
        task.add_done_callback(_tasks.discard)
        return {"started": True}

    @app.delete("/api/alerts/{aid}/triage")
    async def triage_forget(aid: int):
        """Remove the verdict (automatic triage may then look at the alert again)."""
        await db.pool().execute("UPDATE alerts SET data = data - 'triage' - 'triage_running' WHERE id = $1", aid)
        return {"ok": True}

    # --------------------------------------------------------------- actions ---
    @app.get("/api/ai/actions")
    async def actions_config():
        return {"enabled": bool(settings.ai_actions), "allowed": ai_actions.allowed(settings)}

    @app.post("/api/ai/actions")
    async def actions_decide(request: Request, payload: dict = Body(...)):
        """Approve (run) or dismiss a proposal of the analyst. The proposal is read from the stored conversation, not
        from the request: what runs is what the card showed."""
        try:
            chat_id, call_id = int(payload.get("chat_id")), str(payload.get("call_id") or "")
        except (TypeError, ValueError) as exc:
            raise HTTPException(400, "chat_id and call_id are needed") from exc
        approve = bool(payload.get("approve"))
        try:
            out = await ai_actions.decide(settings, chat_id, call_id, approve, _user(request), client_ip(request))
        except LookupError as exc:
            raise HTTPException(404, str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from exc
        request.state.audit = {"chat": chat_id, "decision": out.get("status"),
                               "action": (out.get("proposal") or {}).get("action"),
                               "what": (out.get("proposal") or {}).get("summary")}
        return out

    # ---------------------------------------------------- plain-language search ---
    @app.post("/api/events/ask")
    async def events_ask(payload: dict = Body(...)):
        need_ai()
        if not settings.ai_nl_search:
            raise HTTPException(400, "Plain-language search is off (Settings › AI analyst)")
        try:
            return await ai_search.ask(analyst, settings, str(payload.get("question") or ""))
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        except RuntimeError as exc:
            raise HTTPException(502, str(exc)) from exc

    # ----------------------------------------------------------------- usage ---
    @app.get("/api/ai/usage")
    async def usage(days: int = Query(30, ge=1, le=3650), refresh: bool = False):
        out = await ai_usage.summary(settings, days)
        out["subscription"] = db.jsonable(await ai_subscription.state(settings, force=refresh))
        out["triage"] = await ai_triage.state(settings)
        out["ai"] = settings.ai_enabled
        out["privacy"] = {"general": bool(settings.ai_privacy), "triage": str(settings.ai_triage_privacy),
                          "search": str(settings.ai_nl_privacy)}
        return out
