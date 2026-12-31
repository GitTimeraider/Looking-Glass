"""Configuration export and import (Settings › Export / import): move a setup to another installation, keep a
copy before a big change, or share rules.

The file is JSON with one part per section; every section can be left out on export and skipped on import:

* settings            - everything under Settings (not the secrets)
* secrets             - passwords, API keys and tokens, readable - only when ticked on export
* alert_filters       - Alerts › Filters
* notification_rules  - Settings › Email & notifications › rules
* custom_rules        - Alerts › Custom rules
* container_log_rules - Unraid › container log rules
* checklists          - Incidents › Checklists
* devices             - what you typed about devices: name, notes, tags, trusted, type, own limits (by MAC)

Never in the file: users, passwords of users, passkeys, sessions, events, alerts, reports. Import validates every
value with the same checks as the pages that edit them; a preview shows what would change before anything is
written. ``merge`` adds and updates (rules are matched by name), ``replace`` first empties the rule lists that are
in the file. Settings are always merged: a setting that is not in the file keeps its value.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from . import __version__, app_config, checklists, container_watch, custom_rules, db, notify
from . import alert_filters as af

FORMAT = 1
SECTIONS: dict[str, str] = {
    "settings": "Settings (without secrets)",
    "secrets": "Secrets: passwords, API keys, tokens (readable in the file!)",
    "alert_filters": "Alert filters",
    "notification_rules": "Notification rules",
    "custom_rules": "Custom rules",
    "container_log_rules": "Container log rules",
    "checklists": "Response checklists",
    "devices": "Device names, notes, tags, trusted, type and own limits",
}
DEFAULT_EXPORT = [s for s in SECTIONS if s != "secrets"]
# rule tables: section -> (table, columns that are exported / imported)
TABLES: dict[str, tuple[str, tuple[str, ...]]] = {
    "alert_filters": ("alert_filters", ("name", "enabled", "max_severity", "rules", "contains", "networks", "action", "match_mode",
                                        "text_mode", "set_severity", "src_ports", "dst_ports", "tags")),
    "notification_rules": ("notification_rules", ("name", "enabled", "recipients", "min_severity", "rules", "contains", "networks",
                                                  "match_mode", "text_mode", "on_escalation", "min_interval", "tags")),
    "custom_rules": ("custom_rules", ("name", "enabled", "description", "filter", "tags", "group_by", "count_of", "threshold",
                                      "window_min", "severity", "title", "mitre", "cooldown_min")),
    "container_log_rules": ("container_log_rules", ("name", "enabled", "server_id", "containers", "match", "ignore", "threshold",
                                                    "minutes", "severity")),
    "checklists": ("checklists", ("name", "enabled", "rules", "steps")),
}
DEVICE_KEYS = ("mac", "name", "notes", "tags", "trusted", "device_type", "limits")


class TransferError(ValueError):
    pass


# ---------------------------------------------------------------- export ---
async def export(settings: Any, sections: list[str] | None = None) -> dict[str, Any]:
    wanted = [s for s in (sections or DEFAULT_EXPORT) if s in SECTIONS]
    pool = db.pool()
    out: dict[str, Any] = {"app": "looking-glass", "format": FORMAT, "version": __version__,
                           "exported_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "sections": {}}
    sec = out["sections"]
    if "settings" in wanted:
        sec["settings"] = {f.key: getattr(settings, f.key) for f in app_config.FIELDS if f.kind != "secret"}
    if "secrets" in wanted:
        sec["secrets"] = {f.key: getattr(settings, f.key) for f in app_config.FIELDS
                          if f.kind == "secret" and getattr(settings, f.key)}
    for name, (table, cols) in TABLES.items():
        if name in wanted:
            rows = await pool.fetch(f"SELECT {', '.join(cols)} FROM {table} ORDER BY id")
            sec[name] = db.records(rows)
    if "devices" in wanted:
        from .behavior import clean_limits  # noqa: F401 - the same shape comes back on import
        rows = await pool.fetch(
            "SELECT mac, CASE WHEN name_source = 'manual' THEN hostname END AS name, notes, tags, trusted, device_type, limits "
            "FROM devices WHERE name_source = 'manual' OR coalesce(notes, '') <> '' OR tags <> '{}' OR trusted "
            "OR device_type IS NOT NULL OR limits <> '{}'::jsonb ORDER BY mac")
        sec["devices"] = db.records(rows)
    return out


# ---------------------------------------------------------------- import ---
def check_file(doc: Any) -> dict[str, Any]:
    if not isinstance(doc, dict) or doc.get("app") != "looking-glass" or not isinstance(doc.get("sections"), dict):
        raise TransferError("This is not a Looking Glass configuration file (made with Settings › Export / import).")
    if int(doc.get("format") or 0) > FORMAT:
        raise TransferError(f"This file comes from a newer Looking Glass (format {doc.get('format')}). Update this "
                            "installation first.")
    return doc["sections"]


def _clean_rule(section: str, row: Any) -> dict[str, Any]:
    if not isinstance(row, dict):
        raise ValueError("not an object")
    if section == "alert_filters":
        return af.clean(row)
    if section == "notification_rules":
        return notify.clean(row)
    if section == "custom_rules":
        return custom_rules.clean(row)
    if section == "checklists":
        return checklists.clean(row)
    return container_watch.clean_rule(row)


def _clean_device(row: Any) -> dict[str, Any]:
    from .behavior import clean_limits, clean_type
    from .parsers.common import real_name
    if not isinstance(row, dict) or not isinstance(row.get("mac"), str) or len(row["mac"]) < 11:
        raise ValueError("a device needs its MAC address")
    notes = row.get("notes")
    return {"mac": row["mac"].lower(), "name": real_name(row.get("name")), "notes": str(notes)[:4000] if notes else None,
            "tags": af.clean_tags(row.get("tags")), "trusted": bool(row.get("trusted")),
            "device_type": clean_type(row.get("device_type")), "limits": clean_limits(row.get("limits") or {})}


def _same(a: Any, b: Any) -> bool:
    norm = lambda v: None if v in ("", [], {}, None) else v  # noqa: E731
    return norm(a) == norm(b)


async def plan(settings: Any, doc: Any, sections: list[str] | None = None, mode: str = "merge") -> dict[str, Any]:
    """What an import would do - nothing is written. Returns {sections: {name: {...counts, items, errors}}, ok} and,
    under ``_apply``, the validated values for apply()."""
    data = check_file(doc)
    if mode not in ("merge", "replace"):
        raise TransferError("mode: merge or replace")
    wanted = [s for s in SECTIONS if s in data and (sections is None or s in sections)]
    pool = db.pool()
    result: dict[str, Any] = {}
    todo: dict[str, Any] = {}
    # ---- settings and secrets
    for name in ("settings", "secrets"):
        if name not in wanted:
            continue
        raw = data[name] if isinstance(data[name], dict) else {}
        items, errors, values = [], [], {}
        unknown = []
        for key, value in raw.items():
            f = app_config.BY_KEY.get(key)
            if f is None:
                unknown.append(key)
                continue
            if (f.kind == "secret") != (name == "secrets"):
                continue  # a secret in the settings part (or the other way round): ignored
            try:
                new = str(value or "").strip() if f.kind == "secret" else app_config._coerce(f, value)
            except (app_config.SettingsError, ValueError, TypeError) as exc:
                errors.append(f"{f.label}: {exc}")
                continue
            if f.kind == "secret" and not new:
                continue
            if new != getattr(settings, key):
                values[key] = new
                shown = (lambda v: "(set)" if v else "(empty)") if f.kind == "secret" else (lambda v: _short(v))
                items.append({"key": key, "label": f.label, "group": app_config.GROUPS.get(f.group, f.group),
                              "old": shown(getattr(settings, key)), "new": shown(new)})
        result[name] = {"label": SECTIONS[name], "in_file": len(raw), "change": len(items), "items": items, "errors": errors,
                        "unknown": sorted(unknown)}
        todo[name] = values
    # ---- rule lists
    for name, (table, cols) in TABLES.items():
        if name not in wanted:
            continue
        rows = data[name] if isinstance(data[name], list) else []
        existing = db.records(await pool.fetch(f"SELECT id, {', '.join(cols)} FROM {table} ORDER BY id"))
        by_name = {(r.get("name") or "").lower(): r for r in existing if r.get("name")}
        servers = {r["id"] for r in await pool.fetch("SELECT id FROM unraid_servers")} if name == "container_log_rules" else set()
        add, update, same, errors, items = [], [], 0, [], []
        for i, row in enumerate(rows, 1):
            label = (row.get("name") if isinstance(row, dict) else None) or f"#{i}"
            try:
                clean = _clean_rule(name, row)
                if name == "container_log_rules":
                    await container_watch.check_regex(clean)
                    if clean.get("server_id") not in servers:
                        clean["server_id"] = None  # the server ids of another installation: every server
            except ValueError as exc:
                errors.append(f"{label}: {exc}")
                continue
            clean = {c: clean.get(c) for c in cols}
            old = by_name.get((clean.get("name") or "").lower()) if mode == "merge" and clean.get("name") else None
            if old is None:
                add.append(clean)
                items.append({"what": "add", "name": label})
            elif all(_same(old.get(c), clean.get(c)) for c in cols):
                same += 1
            else:
                update.append((old["id"], clean))
                items.append({"what": "update", "name": label})
        result[name] = {"label": SECTIONS[name], "in_file": len(rows), "add": len(add), "update": len(update), "same": same,
                        "remove": len(existing) if mode == "replace" else 0, "items": items, "errors": errors}
        todo[name] = {"add": add, "update": update}
    # ---- devices
    if "devices" in wanted:
        rows = data["devices"] if isinstance(data["devices"], list) else []
        known = {r["mac"]: r for r in db.records(await pool.fetch(
            "SELECT mac, CASE WHEN name_source = 'manual' THEN hostname END AS name, notes, tags, trusted, device_type, limits "
            "FROM devices"))}
        update, add, same, errors, items = [], [], 0, [], []
        for row in rows:
            try:
                clean = _clean_device(row)
            except ValueError as exc:
                errors.append(f"{row.get('mac') if isinstance(row, dict) else '?'}: {exc}")
                continue
            old = known.get(clean["mac"])
            if old is None:
                add.append(clean)
                items.append({"what": "add (not seen here yet)", "name": clean["name"] or clean["mac"]})
            elif all(_same(old.get(k), clean.get(k)) for k in DEVICE_KEYS):
                same += 1
            else:
                update.append(clean)
                items.append({"what": "update", "name": clean["name"] or clean["mac"]})
        result["devices"] = {"label": SECTIONS["devices"], "in_file": len(rows), "add": len(add), "update": len(update),
                             "same": same, "remove": 0, "items": items, "errors": errors}
        todo["devices"] = {"add": add, "update": update}
    for part in result.values():
        part["items"] = part["items"][:300]
    return {"sections": result, "mode": mode, "from_version": doc.get("version"), "exported_at": doc.get("exported_at"),
            "not_in_file": [s for s in SECTIONS if s not in data],
            "errors": sum(len(p["errors"]) for p in result.values()), "_apply": todo}


def _short(value: Any) -> str:
    text = ", ".join(str(x) for x in value) if isinstance(value, (list, tuple)) else str(value)
    text = text.replace("\n", " ⏎ ")
    return text if len(text) <= 80 else text[:77] + "…"


async def apply(settings: Any, doc: Any, sections: list[str] | None = None, mode: str = "merge") -> dict[str, Any]:
    """Import: everything that passed validation is written (rule lists and devices in one transaction); rows with
    errors are skipped and reported."""
    p = await plan(settings, doc, sections, mode)
    todo = p.pop("_apply")
    done: dict[str, Any] = {}
    changes = {**todo.get("settings", {}), **todo.get("secrets", {})}
    if changes:
        try:
            changed = await app_config.save(settings, changes)
        except app_config.SettingsError as exc:
            raise TransferError(f"Settings: {exc}") from exc
        done["settings"] = len(changed)
    async with db.pool().acquire() as conn, conn.transaction():
        for name, (table, cols) in TABLES.items():
            if name not in todo:
                continue
            if mode == "replace":
                await conn.execute(f"DELETE FROM {table}")
            marks = ", ".join(f"${i}" for i in range(1, len(cols) + 1))
            for row in todo[name]["add"]:
                await conn.execute(f"INSERT INTO {table} ({', '.join(cols)}) VALUES ({marks})", *(row[c] for c in cols))
            sets = ", ".join(f"{c} = ${i}" for i, c in enumerate(cols, 2))
            for rid, row in todo[name]["update"]:
                await conn.execute(f"UPDATE {table} SET {sets} WHERE id = $1", rid, *(row[c] for c in cols))
            done[name] = len(todo[name]["add"]) + len(todo[name]["update"])
        if "devices" in todo:
            for d in todo["devices"]["add"]:
                await conn.execute("INSERT INTO devices (mac) VALUES ($1) ON CONFLICT DO NOTHING", d["mac"])
            for d in todo["devices"]["add"] + todo["devices"]["update"]:
                await conn.execute("UPDATE devices SET notes = $2, tags = $3, trusted = $4, device_type = $5, limits = $6 "
                                   "WHERE mac = $1", d["mac"], d["notes"], d["tags"], d["trusted"], d["device_type"], d["limits"])
                if d["name"]:
                    await conn.execute("UPDATE devices SET hostname = $2, name_source = 'manual', name_rank = 100 WHERE mac = $1",
                                       d["mac"], d["name"])
            done["devices"] = len(todo["devices"]["add"]) + len(todo["devices"]["update"])
    af.invalidate()
    for part in p["sections"].values():
        part.pop("items", None)
    return {"ok": True, "written": done, **p}
