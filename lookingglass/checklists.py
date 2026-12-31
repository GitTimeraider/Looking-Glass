"""Response checklists (General › Incidents › Checklists): what to do, step by step, per kind of alert.

A checklist has steps and the alert rules it is for ('*' = every incident). When an incident gets alerts, the steps of the
matching checklists are copied into it (``incident_steps``), each step once. From then on they belong to the incident:
editing a checklist never changes a case that is running. Ticking a step says who and when, and goes into the incident's
history. A step you take out does not come back.
"""
from __future__ import annotations

from typing import Any

from . import alert_filters as af
from . import db
from .config import get_settings

NAME_MAX, STEP_MAX, STEPS_MAX = 100, 500, 50

DEFAULTS: list[tuple[str, list[str], list[str]]] = [
    ("Every incident", ["*"], [
        "Read the alerts and decide: real, harmless or unclear? Write it down as a note",
        "Find out what the device or address is and whether you know it",
        "Look at the timeline: what happened just before the first alert?"]),
    ("Device that may be compromised", [
        "attack_chain", "beaconing", "coordinated_beaconing", "coordinated_activity", "shared_destination", "infection_spread",
        "internal_pivot", "lateral_movement", "threat_intel_outbound", "threat_feed", "malicious_tls", "crypto_mining", "dns_tunnel",
        "dns_dga", "proxyware", "tunnel_service", "oast_callback", "risk_score", "proxy_callback"], [
        "Cut the device off: Quarantine, or pull its cable / block it in UniFi",
        "Check which other devices it contacted, and look at those too",
        "Find the program behind it: recently installed apps, browser extensions, containers",
        "Update or reinstall the device; when in doubt, wipe it",
        "Change the passwords that were used on it, from another device",
        "Release the quarantine and watch the device for a few days"]),
    ("Suspicious login", [
        "brute_force", "distributed_brute_force", "password_spray", "success_after_failures", "login_new_location",
        "compromised_login", "cross_system_login", "canary_user", "defense_impairment", "admin_login"], [
        "Ask the owner of the account: was it you?",
        "If not: change the password and end all sessions of the account",
        "Check what was changed after the login (audit log, OPNsense configuration history, new users and keys)",
        "Switch on MFA for the account",
        "Close the login page to the internet, or put it behind the VPN"]),
    ("Attack on a website or service", [
        "web_attack", "web_scanner", "web_container_trouble", "honeypot", "ban_bypass", "fail2ban", "exposed_service", "ids"], [
        "Check whether a request got a successful answer",
        "Block the address",
        "Update the attacked application and its container image",
        "Look in the application's own log for new accounts, uploads and errors",
        "Decide whether it has to be reachable from the internet at all"]),
    ("Unknown device or fake network", ["new_device", "arp_spoofing", "unifi_rogue_dhcp", "unifi_evil_twin"], [
        "Find out where it is connected (access point or switch port)",
        "Compare the vendor and name with what you own",
        "Known: name it and mark it trusted. Unknown: quarantine it",
        "Change the Wi-Fi password if someone joined who should not have"]),
    ("Data leaving the network", ["upload_volume", "exfil_service", "volume_spike"], [
        "Find out where the data went and how much",
        "Check for an ordinary reason: a backup, a photo sync, a video call",
        "No reason found: cut the device off",
        "List what the device had access to"]),
    ("Container", ["container_drift", "container_new", "container_vuln", "unraid_container_errors"], [
        "Check whether you or an update made the change",
        "Not you: stop the container and keep it for a look inside",
        "Update the image, or go back to the setup you accepted",
        "Change the credentials the container knew"]),
]


class ChecklistError(ValueError):
    """A change that is refused, with a readable reason."""


def clean(payload: dict[str, Any]) -> dict[str, Any]:
    name = " ".join(str(payload.get("name") or "").split())[:NAME_MAX]
    if not name:
        raise ChecklistError("Give the checklist a name.")

    def items(key: str) -> list[str]:
        raw = payload.get(key) or []
        raw = raw.splitlines() if isinstance(raw, str) else raw
        if not isinstance(raw, (list, tuple)):
            raise ChecklistError(f"{key} must be a list")
        return list(dict.fromkeys(t for x in raw if (t := " ".join(str(x).split()))))
    rules, steps = items("rules"), items("steps")
    if not rules:
        raise ChecklistError("Tick at least one kind of alert, or every incident.")
    if unknown := [r for r in rules if r != "*" and r not in af.RULE_NAMES]:
        raise ChecklistError(f"unknown rule {', '.join(unknown[:5])}")
    if not steps:
        raise ChecklistError("Write at least one step.")
    if len(steps) > STEPS_MAX or any(len(x) > STEP_MAX for x in steps):
        raise ChecklistError(f"At most {STEPS_MAX} steps of {STEP_MAX} characters.")
    return {"name": name, "enabled": bool(payload.get("enabled", True)), "rules": ["*"] if "*" in rules else rules, "steps": steps}


async def ensure_defaults(force: bool = False) -> None:
    """The built-in checklists, once. ``force`` (Restore): those that are missing by name, yours stay as they are."""
    if not force and await db.kv_get("checklists:seeded"):
        return
    have = {r["name"].lower() for r in await db.pool().fetch("SELECT name FROM checklists")}
    for name, rules, steps in DEFAULTS:
        if name.lower() not in have:
            await db.pool().execute("INSERT INTO checklists (name, rules, steps) VALUES ($1, $2, $3)", name, rules, steps)
    await db.kv_set("checklists:seeded", True)


async def listing() -> list[dict[str, Any]]:
    await ensure_defaults()
    return db.records(await db.pool().fetch("SELECT id, name, enabled, rules, steps FROM checklists ORDER BY ('*' = ANY(rules)) DESC, name"))


async def save(payload: dict[str, Any], cid: int | None = None) -> int:
    c = clean(payload)
    if await db.pool().fetchval("SELECT 1 FROM checklists WHERE lower(name) = lower($1) AND id IS DISTINCT FROM $2", c["name"], cid):
        raise ChecklistError(f"There is a checklist “{c['name']}” already.")
    if cid is None:
        return await db.pool().fetchval("INSERT INTO checklists (name, enabled, rules, steps) VALUES ($1, $2, $3, $4) RETURNING id", *c.values())
    if not await db.pool().fetchval("UPDATE checklists SET name = $2, enabled = $3, rules = $4, steps = $5 WHERE id = $1 RETURNING id",
                                    cid, *c.values()):
        raise ChecklistError("That checklist does not exist (any more).")
    return cid


async def delete(cid: int) -> None:
    await db.pool().execute("DELETE FROM checklists WHERE id = $1", cid)


# -------------------------------------------------------- inside an incident ---
async def _add(conn, iid: int, checklist: str | None, steps: list[str]) -> int:
    n = 0
    for body in steps:
        n += bool(await conn.fetchval(
            "INSERT INTO incident_steps (incident_id, checklist, body) VALUES ($1, $2, $3) ON CONFLICT (incident_id, body) DO NOTHING RETURNING id",
            iid, checklist, body))
    return n


async def apply(conn, iid: int) -> int:
    """Copy the steps of every checklist that fits the incident's alerts into it. Returns how many were new."""
    if not get_settings().incident_checklists:
        return 0
    n = 0
    for c in await conn.fetch(
            "SELECT name, steps FROM checklists c WHERE enabled AND ('*' = ANY(rules) OR EXISTS "
            "(SELECT 1 FROM alerts a WHERE a.incident_id = $1 AND a.rule = ANY(c.rules))) ORDER BY ('*' = ANY(rules)) DESC, name", iid):
        n += await _add(conn, iid, c["name"], c["steps"])
    return n


async def steps(iid: int) -> list[dict[str, Any]]:
    return db.records(await db.pool().fetch("SELECT id, checklist, body, done_at, done_by FROM incident_steps "
                                            "WHERE incident_id = $1 AND NOT removed ORDER BY id", iid))


async def add(iid: int, by: str | None, checklist_id: int | None = None, body: Any = None) -> int:
    """A whole checklist, or one step of your own, into an incident."""
    async with db.pool().acquire() as conn, conn.transaction():
        if not await conn.fetchval("SELECT 1 FROM incidents WHERE id = $1", iid):
            raise ChecklistError("That incident does not exist (any more).")
        if checklist_id is not None:
            c = await conn.fetchrow("SELECT name, steps FROM checklists WHERE id = $1", checklist_id)
            if not c:
                raise ChecklistError("That checklist does not exist (any more).")
            name, todo = c["name"], list(c["steps"])
        else:
            text = " ".join(str(body or "").split())
            if not text or len(text) > STEP_MAX:
                raise ChecklistError(f"Write the step (at most {STEP_MAX} characters).")
            name, todo = None, [text]
        # asked for by hand: a step that was taken out before comes back
        back = await conn.execute("UPDATE incident_steps SET removed = false WHERE incident_id = $1 AND body = ANY($2::text[]) AND removed",
                                  iid, todo)
        return await _add(conn, iid, name, todo) + int(back.split()[-1])


async def tick(iid: int, sid: int, done: bool, by: str | None) -> None:
    from .incidents import _note
    async with db.pool().acquire() as conn, conn.transaction():
        row = await conn.fetchrow(
            "UPDATE incident_steps SET done_at = CASE WHEN $3 THEN now() END, done_by = CASE WHEN $3 THEN $4 END "
            "WHERE id = $2 AND incident_id = $1 AND NOT removed AND (done_at IS NOT NULL) <> $3 RETURNING body", iid, sid, done, by)
        if row:
            await _note(conn, iid, ("Done: " if done else "Not done after all: ") + row["body"], by)


async def remove(iid: int, sid: int, by: str | None) -> None:
    from .incidents import _note
    async with db.pool().acquire() as conn, conn.transaction():
        row = await conn.fetchrow("UPDATE incident_steps SET removed = true WHERE id = $2 AND incident_id = $1 AND NOT removed RETURNING body",
                                  iid, sid)
        if row:
            await _note(conn, iid, f"Step taken out: {row['body']}", by)
