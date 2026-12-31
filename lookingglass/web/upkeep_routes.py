"""API of certificates, IP reputation, capacity and SMART trends, the security score, response checklists and the
scheduled backups of Looking Glass itself."""
from __future__ import annotations

import asyncio
import secrets
import time
from typing import Any

from fastapi import Body, FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse

from .. import (alert_filters, app_config, audit, auth, autobackup, capacity, certs, checklists, db, reputation, score,
                smart)
from ..config import Settings
from ..feature_config import cert_host, lines, text_lines
from .auth_routes import client_ip


def _user(request: Request) -> str | None:
    user = getattr(request.state, "user", None)
    return user.get("username") if isinstance(user, dict) else None


def register(app: FastAPI, settings: Settings) -> None:
    async def last_check(name: str) -> dict[str, Any]:
        return (await db.kv_get("checks:status", {}) or {}).get(name) or {}

    # ----------------------------------------------------------- certificates ---
    @app.get("/api/certs")
    async def certs_list():
        return {"enabled": settings.cert_enabled, "certs": await certs.listing(settings), "check": await last_check("certs"),
                "suggestions": await certs.suggestions(settings), "warn_days": settings.cert_warn_days}

    @app.post("/api/certs/hosts")
    async def certs_hosts(request: Request, payload: dict = Body(...)):
        """Add a host to Settings › Certificates › Hosts to check, or take it off again (remove: true)."""
        text = str(payload.get("host") or "").strip()
        try:
            h = cert_host(text)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        rows = [ln for ln in text_lines(settings.cert_hosts) if (x := cert_host(ln)) and (x["host"], x["port"]) != (h["host"], h["port"])]
        if not payload.get("remove"):
            rows.append(text)
        try:
            await app_config.save(settings, {"cert_hosts": "\n".join(rows)})
        except app_config.SettingsError as exc:
            raise HTTPException(400, str(exc)) from exc
        request.state.audit = {"host": text, "remove": bool(payload.get("remove"))}
        from ..checks import request as run_check
        await run_check("certs")
        return {"ok": True}

    # ---------------------------------------------------------- IP reputation ---
    @app.get("/api/reputation")
    async def reputation_state():
        st = await db.kv_get("reputation:state", {}) or {}
        return {"providers": [reputation.NAMES[p] for p in reputation.providers(settings)], "auto": settings.rep_auto_severity,
                "used": st.get("used", {}), "max_day": settings.rep_max_day, "problems": st.get("problems", [])}

    @app.post("/api/reputation")
    async def reputation_lookup(request: Request, payload: dict = Body(...)):
        request.state.audit = {"ip": str(payload.get("ip"))[:64]}
        try:
            return await reputation.lookup(payload.get("ip"), settings, force=bool(payload.get("force")))
        except reputation.ReputationError as exc:
            raise HTTPException(400, str(exc)) from exc

    # -------------------------------------------------------- capacity & SMART ---
    @app.get("/api/capacity")
    async def capacity_list():
        return {"enabled": settings.capacity_enabled, "items": await capacity.items(settings), "check": await last_check("capacity"),
                "min_days": settings.capacity_min_days, "history_days": settings.capacity_history_days,
                "warn_days": settings.capacity_warn_days,
                "hidden": [k for k in app_config.BY_KEY["capacity_kinds"].choices if k not in lines(settings.capacity_kinds)]}

    @app.get("/api/smart")
    async def smart_list():
        return {"enabled": settings.smart_enabled, "disks": db.jsonable(await smart.disks(settings)), "check": await last_check("smart"),
                "sources": await db.kv_get("smart:status", {}) or {}, "window": settings.smart_window_days,
                "attrs": {k: v[0] for k, v in smart.ATTRS.items()}}

    # --------------------------------------------------------- security score ---
    @app.get("/api/score")
    async def score_now(days: int = Query(365, ge=7, le=1100)):
        return {**await score.current(settings), "history": await score.history(days)}

    @app.post("/api/score/skip")
    async def score_skip(request: Request, payload: dict = Body(...)):
        key, skip = str(payload.get("key") or ""), bool(payload.get("skip"))
        if not key.replace("_", "").isalnum() or len(key) > 40:
            raise HTTPException(400, "Unknown check.")
        now = [k for k in lines(settings.score_skip) if k != key] + ([key] if skip else [])
        await app_config.save(settings, {"score_skip": ", ".join(now)})
        request.state.audit = {"check": key, "skip": skip}
        return {"ok": True}

    # ------------------------------------------------------------- checklists ---
    def refuse(exc: Exception) -> HTTPException:
        return HTTPException(400, str(exc))

    @app.get("/api/checklists")
    async def checklists_list():
        return {"checklists": await checklists.listing(), "on": settings.incident_checklists,
                "rules": [{"group": g, "rules": [{"rule": r, "label": label} for r, label in rs]} for g, rs in alert_filters.RULES.items()]}

    @app.post("/api/checklists")
    async def checklists_add(request: Request, payload: dict = Body(...)):
        try:
            cid = await checklists.save(payload)
        except checklists.ChecklistError as exc:
            raise refuse(exc) from exc
        request.state.audit = {"checklist": cid, "name": payload.get("name")}
        return {"ok": True, "id": cid}

    @app.post("/api/checklists/restore")
    async def checklists_restore():
        await checklists.ensure_defaults(force=True)
        return {"ok": True}

    @app.put("/api/checklists/{cid}")
    async def checklists_change(cid: int, request: Request, payload: dict = Body(...)):
        request.state.audit = {"checklist": cid, "name": payload.get("name")}
        try:
            await checklists.save(payload, cid)
        except checklists.ChecklistError as exc:
            raise refuse(exc) from exc
        return {"ok": True}

    @app.delete("/api/checklists/{cid}")
    async def checklists_delete(cid: int, request: Request):
        request.state.audit = {"checklist": cid}
        await checklists.delete(cid)
        return {"ok": True}

    @app.post("/api/incidents/{iid}/steps")
    async def step_add(iid: int, request: Request, payload: dict = Body(...)):
        """{"checklist": id} = all its steps, {"body": text} = one of your own."""
        cid = payload.get("checklist")
        request.state.audit = {"incident": iid, "checklist": cid}
        try:
            return {"ok": True, "added": await checklists.add(iid, _user(request), int(cid) if cid else None, payload.get("body"))}
        except (checklists.ChecklistError, TypeError) as exc:
            raise refuse(exc) from exc

    @app.put("/api/incidents/{iid}/steps/{sid}")
    async def step_tick(iid: int, sid: int, request: Request, payload: dict = Body(...)):
        request.state.audit = {"incident": iid, "step": sid, "done": bool(payload.get("done"))}
        await checklists.tick(iid, sid, bool(payload.get("done")), _user(request))
        return {"ok": True}

    @app.delete("/api/incidents/{iid}/steps/{sid}")
    async def step_remove(iid: int, sid: int, request: Request):
        request.state.audit = {"incident": iid, "step": sid}
        await checklists.remove(iid, sid, _user(request))
        return {"ok": True}

    # ------------------------------------------- scheduled backups of itself ---
    tokens: dict[str, tuple[float, str, str]] = {}  # one-time downloads: token -> (until, file, user)
    running: set[asyncio.Task] = set()

    @app.get("/api/admin/autobackup")
    async def autobackup_status():
        return {"on": settings.backup_auto, "problem": autobackup.problem(settings), "folder": str(autobackup.folder(settings)),
                "status": await db.kv_get("autobackup:status", {}) or {}, "running": dict(autobackup.RUNNING) or None,
                "files": await asyncio.to_thread(autobackup.files, settings)}

    @app.post("/api/admin/autobackup/run")
    async def autobackup_run():
        if why := autobackup.problem(settings):
            raise HTTPException(400, f"{why}. Save it first.")
        if autobackup.RUNNING:
            raise HTTPException(409, "A backup is already being made - wait for it to finish.")
        task = asyncio.create_task(autobackup.run(settings))
        running.add(task)
        task.add_done_callback(running.discard)
        return {"ok": True}

    @app.post("/api/admin/autobackup/download")
    async def autobackup_token(request: Request, payload: dict = Body(...)):
        """Asks for the account's password: the passphrase alone would not stop somebody at an unlocked browser, who can
        set a new one and make a backup with it."""
        user, name = request.state.user, str(payload.get("name") or "")
        request.state.audit = {"file": name[:100]}
        if not await asyncio.to_thread(auth.verify_password, str(payload.get("password", "")), user["password_hash"]):
            raise HTTPException(403, "Wrong password.")
        try:
            autobackup.path_of(settings, name)
        except autobackup.BackupError as exc:
            raise HTTPException(404, str(exc)) from exc
        now = time.time()
        for t in [t for t, v in tokens.items() if v[0] < now]:
            tokens.pop(t, None)
        token = secrets.token_urlsafe(24)
        tokens[token] = (now + 120, name, user["username"])
        return {"token": token}

    @app.get("/api/admin/autobackup/file/{token}")
    async def autobackup_file(token: str, request: Request):
        until, name, user = tokens.pop(token, (0, "", ""))
        if until < time.time() or user != request.state.user["username"]:
            raise HTTPException(404, "This download is no longer valid - press Download again.")
        try:
            path = autobackup.path_of(settings, name)
        except autobackup.BackupError as exc:
            raise HTTPException(404, str(exc)) from exc
        await audit.record("backup", user, client_ip(request), "download", detail={"file": name, "size": path.stat().st_size})
        return FileResponse(path, media_type="application/octet-stream", filename=name, headers={"Cache-Control": "no-store"})

    @app.delete("/api/admin/autobackup/{name}")
    async def autobackup_delete(name: str, request: Request):
        request.state.audit = {"file": name[:100]}
        try:
            autobackup.path_of(settings, name).unlink(missing_ok=True)
        except autobackup.BackupError as exc:
            raise HTTPException(404, str(exc)) from exc
        return {"ok": True}
