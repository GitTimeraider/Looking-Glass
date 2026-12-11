"""API of Container security (vulnerabilities, changes), Custom rules and the "run now" of the periodic checks."""
from __future__ import annotations

import logging
import time
from typing import Any

from fastapi import Body, FastAPI, HTTPException, Query, Request

from .. import checks, custom_rules, db, drift
from ..config import Settings
from .feature_routes import export_response

log = logging.getLogger(__name__)

VULN_SORT = {"risk": "v.kev DESC, CASE v.severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 "
                     "ELSE 1 END DESC, v.epss DESC NULLS LAST, v.cvss DESC NULLS LAST",
             "new": "v.first_seen DESC", "epss": "v.epss DESC NULLS LAST", "cvss": "v.cvss DESC NULLS LAST",
             "image": "i.image, v.package", "package": "v.package, v.version"}


def register(app: FastAPI, settings: Settings) -> None:
    # ------------------------------------------------------- periodic checks ---
    @app.get("/api/checks")
    async def checks_status():
        st = await db.kv_get("checks:status", {}) or {}
        out = []
        for name, (label, enabled, interval, _) in checks.CHECKS.items():
            try:
                on = bool(enabled(settings))
            except Exception:  # noqa: BLE001
                on = False
            out.append({"name": name, "label": label, "enabled": on, "interval": float(interval(settings)), **(st.get(name) or {})})
        return {"checks": out, "now": time.time()}

    @app.post("/api/checks/{name}/run")
    async def checks_run(name: str):
        try:
            await checks.request(name)
        except ValueError as exc:
            raise HTTPException(404, str(exc)) from exc
        return {"ok": True}

    # ------------------------------------------------------ vulnerabilities ---
    # Settings › Container vulnerabilities › Hide negligible vulnerabilities: what is still shown
    _VULN_SHOWN = "(v.severity IS DISTINCT FROM 'negligible' OR v.counts)"

    @app.get("/api/vulns/summary")
    async def vulns_summary():
        pool = db.pool()
        shown = _VULN_SHOWN if settings.vuln_hide_negligible else "true"
        images = db.records(await pool.fetch(
            "SELECT i.key, i.image, i.containers, i.distro, i.status, i.vuln_at, i.vuln_error, i.vuln_first_at, "
            f"count(v.*) FILTER (WHERE v.fixed_at IS NULL AND {shown}) found, count(v.*) FILTER (WHERE v.counts AND v.fixed_at IS NULL) counting, "
            "count(v.*) FILTER (WHERE v.counts AND v.fixed_at IS NULL AND v.severity = 'critical') critical, "
            "count(v.*) FILTER (WHERE v.counts AND v.fixed_at IS NULL AND v.severity = 'high') high, "
            "count(v.*) FILTER (WHERE v.counts AND v.fixed_at IS NULL AND v.kev) kev "
            "FROM image_packages i LEFT JOIN vuln_findings v ON v.image_key = i.key GROUP BY i.key ORDER BY counting DESC, i.image"))
        why = db.records(await pool.fetch(
            "SELECT regexp_replace(coalesce(why_not, ''), ' \\(.*$| [0-9].*$', '') reason, count(*) n FROM vuln_findings v "
            f"WHERE fixed_at IS NULL AND NOT counts AND {shown} GROUP BY 1 ORDER BY n DESC LIMIT 30"))
        # which images are on the ignore list (Settings › Container vulnerabilities › Images / containers to ignore), and
        # by which entry - shown in the list and taken off again with one click
        import fnmatch

        from ..feature_config import lines
        from ..vulns import image_context
        patterns = lines(settings.vuln_ignore_images)
        for img in images:
            names = [n.lower() for n in image_context(img)["names"] if n]
            img["ignored_by"] = next((p for p in patterns if any(fnmatch.fnmatch(n, p.lower()) for n in names)), None)
        return {"enabled": settings.vuln_enabled, "packages_enabled": settings.pkg_enabled,
                "status": await db.kv_get("vulns:status", {}) or {}, "queued": await db.kv_get("vulns:request"),
                "images": images, "left_out": why, "now": time.time(), "hide_negligible": settings.vuln_hide_negligible}

    @app.get("/api/vulns")
    async def vulns_list(request: Request, show: str = "counting", image: str | None = None, q: str | None = None,
                         severity: str | None = None, sort: str = "risk", limit: int = Query(300, ge=1, le=5000),
                         offset: int = Query(0, ge=0), format: str | None = None,  # noqa: A002
                         kev: bool = False):
        """show: counting (what passes the settings) | left_out (with the reason) | fixed | found (not fixed) | all.
        kev: only those on the list of known exploited vulnerabilities."""
        cond, args = [], []

        def arg(v: Any) -> str:
            args.append(v)
            return f"${len(args)}"
        cond.append({"counting": "v.counts AND v.fixed_at IS NULL", "left_out": "NOT v.counts AND v.fixed_at IS NULL",
                     "fixed": "v.fixed_at IS NOT NULL", "found": "v.fixed_at IS NULL",
                     "all": "true"}.get(show, "v.counts AND v.fixed_at IS NULL"))
        if image:
            cond.append(f"v.image_key = {arg(image)}")
        if kev:
            cond.append("v.kev")
        if settings.vuln_hide_negligible:
            cond.append(_VULN_SHOWN)
        if severity:
            cond.append(f"v.severity = ANY({arg(severity.split(','))}::text[])")
        if q:
            a = arg("%" + q.replace("%", "\\%") + "%")
            cond.append(f"(v.vuln_id ILIKE {a} OR v.package ILIKE {a} OR i.image ILIKE {a} OR v.description ILIKE {a})")
        sql = ("SELECT v.image_key, i.image, i.containers, v.vuln_id, v.package, v.version, v.pkg_type, v.severity, v.cvss, v.epss, v.kev, "
               "v.fix_state, v.fix_versions, v.match_type, v.namespace, v.locations, v.description, v.url, v.counts, v.why_not, "
               "v.first_seen, v.last_seen, v.fixed_at FROM vuln_findings v JOIN image_packages i ON i.key = v.image_key "
               f"WHERE {' AND '.join(cond)} ORDER BY {VULN_SORT.get(sort, VULN_SORT['risk'])}, v.vuln_id ")
        if format:
            rows = await db.pool().fetch(sql + f"LIMIT {arg(settings.export_max_rows)}", *args)
            return export_response(settings, "vulnerabilities", format, [
                "image", "vuln_id", "package", "version", "pkg_type", "severity", "cvss", "epss", "kev", "fix_state", "fix_versions",
                "match_type", "namespace", "locations", "counts", "why_not", "first_seen", "fixed_at", "url"], rows)
        total = await db.pool().fetchval(
            f"SELECT count(*) FROM vuln_findings v JOIN image_packages i ON i.key = v.image_key WHERE {' AND '.join(cond)}", *args)
        rows = await db.pool().fetch(sql + f"LIMIT {arg(limit)} OFFSET {arg(offset)}", *args)
        return {"rows": db.records(rows), "total": total}

    @app.post("/api/vulns/update")
    async def vulns_update(request: Request, payload: dict = Body(default={})):
        """Check now: {"all": true}, {"image": key} or {"db": true} (download the vulnerability database)."""
        if not settings.vuln_enabled:
            raise HTTPException(400, "Switch the check on first: Settings › Container vulnerabilities.")
        req = {k: payload[k] for k in ("all", "image", "db") if payload.get(k)}
        await db.kv_set("vulns:request", req or {"all": True})
        scanner = getattr(request.app.state, "vulns", None)
        if scanner:
            scanner.wake.set()
        return {"ok": True}

    @app.post("/api/vulns/ignore")
    async def vulns_ignore(request: Request, payload: dict = Body(...)):
        """Add to (or with "remove": true take from) the ignore lists of the settings. One entry {kind, value, scope}
        or several in "items". kind: cve (optionally only for the image / container pattern in scope), package
        (the same) or image (an image or container name pattern: nothing of it counts)."""
        from .. import app_config
        keys = {"cve": "vuln_ignore_cves", "package": "vuln_ignore_packages", "image": "vuln_ignore_images"}
        items = payload.get("items") if isinstance(payload.get("items"), list) else [payload]
        if not items or len(items) > 2000:
            raise HTTPException(400, "nothing to ignore")
        remove = bool(payload.get("remove"))
        lists: dict[str, list[str]] = {}
        done: list[str] = []
        for it in items:
            kind = it.get("kind") if isinstance(it, dict) else None
            value = str((it or {}).get("value") or "").strip() if isinstance(it, dict) else ""
            scope = str(it.get("scope") or "").strip() if isinstance(it, dict) else ""
            if kind not in keys or not value or " " in value or " " in scope or (kind == "image" and scope):
                raise HTTPException(400, "kind: cve, package or image; value without spaces")
            key = keys[kind]
            current = lists.setdefault(key, [x.strip() for x in str(getattr(settings, key) or "").replace(",", "\n").splitlines()
                                             if x.strip()])
            entry = f"{value} {scope}".strip()
            if remove and entry in current:
                current.remove(entry)
                done.append(entry)
            elif not remove and entry not in current:
                current.append(entry)
                done.append(entry)
        if done:
            try:
                await app_config.save(settings, {k: "\n".join(v) for k, v in lists.items()})
            except app_config.SettingsError as exc:
                raise HTTPException(400, str(exc)) from exc
            await db.kv_set("vulns:request", {"evaluate": True})
            scanner = getattr(request.app.state, "vulns", None)
            if scanner:
                scanner.wake.set()
        request.state.audit = {"unignore" if remove else "ignore": done[:50], "count": len(done)}
        return {"ok": True, "entries": done}

    # ---------------------------------------------------- container changes ---
    @app.get("/api/drift")
    async def drift_list():
        rows = db.records(await db.pool().fetch(
            "SELECT b.server_id, s.name server, b.name, b.accepted, b.current, b.changes, b.changed_at, b.first_seen, b.seen_at "
            "FROM container_baseline b JOIN unraid_servers s ON s.id = b.server_id ORDER BY (b.changes IS NULL), s.name, b.name"))
        return {"enabled": settings.drift_enabled, "status": await db.kv_get("drift:status", {}) or {}, "containers": rows,
                "auto_accept_hours": settings.drift_auto_accept_hours}

    @app.post("/api/drift/accept")
    async def drift_accept(request: Request, payload: dict = Body(...)):
        try:
            n = await drift.accept(int(payload["server_id"]), payload.get("name"))
        except (KeyError, TypeError, ValueError) as exc:
            raise HTTPException(400, "server_id (and optionally name)") from exc
        request.state.audit = {"accepted": payload.get("name") or "all", "server": payload.get("server_id")}
        return {"ok": True, "accepted": n}

    # -------------------------------------------------------- custom rules ---
    def _rule_out(r: Any) -> dict[str, Any]:
        return db.jsonable(dict(r))

    @app.get("/api/custom-rules")
    async def rules_list():
        rows = await db.pool().fetch("SELECT * FROM custom_rules ORDER BY name")
        return {"enabled": settings.custom_rules_enabled, "rules": [_rule_out(r) for r in rows],
                "groups": {k: v[1] for k, v in custom_rules.GROUPS.items()},
                "counts": {k: v[1] for k, v in custom_rules.COUNTS.items()}, "fields": list(custom_rules.FILTER_KEYS)}

    def _clean(payload: dict) -> dict[str, Any]:
        try:
            return custom_rules.clean(payload)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc

    @app.post("/api/custom-rules")
    async def rules_add(payload: dict = Body(...)):
        r = _clean(payload)
        row = await db.pool().fetchrow(
            "INSERT INTO custom_rules (name, enabled, description, filter, tags, group_by, count_of, threshold, window_min, severity, "
            "title, mitre, cooldown_min) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13) RETURNING *", *r.values())
        return _rule_out(row)

    @app.put("/api/custom-rules/{rid}")
    async def rules_edit(rid: int, payload: dict = Body(...)):
        r = _clean(payload)
        row = await db.pool().fetchrow(
            "UPDATE custom_rules SET name = $2, enabled = $3, description = $4, filter = $5, tags = $6, group_by = $7, count_of = $8, "
            "threshold = $9, window_min = $10, severity = $11, title = $12, mitre = $13, cooldown_min = $14, last_error = NULL "
            "WHERE id = $1 RETURNING *", rid, *r.values())
        if not row:
            raise HTTPException(404)
        return _rule_out(row)

    @app.post("/api/custom-rules/{rid}/enabled")
    async def rules_toggle(rid: int, payload: dict = Body(...)):
        await db.pool().execute("UPDATE custom_rules SET enabled = $2 WHERE id = $1", rid, bool(payload.get("enabled")))
        return {"ok": True}

    @app.delete("/api/custom-rules/{rid}")
    async def rules_delete(rid: int):
        await db.pool().execute("DELETE FROM custom_rules WHERE id = $1", rid)
        return {"ok": True}

    @app.post("/api/custom-rules/preview")
    async def rules_preview(payload: dict = Body(...), hours: float = Query(24, gt=0, le=720)):
        r = _clean(payload)
        try:
            return await custom_rules.preview(r, hours)
        except Exception as exc:  # noqa: BLE001 - e.g. an invalid address in the filter
            raise HTTPException(400, f"The search of this rule does not work: {exc}") from exc
