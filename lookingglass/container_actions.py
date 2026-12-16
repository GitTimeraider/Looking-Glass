"""Response action on Unraid: stop / pause (and start / resume) a Docker container from Looking Glass.

Next to blocking an address (blocking.py) this is the way to cut off a *container* that misbehaves - one that was
broken into through its web app, that talks to a malware host, or that eats the server: Systems & devices › Unraid ›
Docker, or the **Stop container…** button on an alert about a container.

It uses the Unraid API (GraphQL mutations ``docker { stop / pause / start / unpause }``), not the Docker socket proxy:
that one is read-only on purpose. The API key of the server therefore needs the right to change Docker (Unraid ›
Settings › Management Access › API Keys: the Docker permission "Update", or the Admin role); the Viewer key of the
installation guide gets a clear error that says so.

Off by default (Settings › Blocking › "Unraid: stop and pause containers"). Safety: the container Looking Glass
itself runs in is refused, and so is every container on the "never stop" list (patterns such as ``postgres*``) - put
your database, reverse proxy and VPN there. Starting a container again is always allowed.

A container stopped here is remembered (``unraid:<server>:held``): the "container is stopped" alert stays quiet for
it until it runs again, and the Docker tab shows who stopped it and why. Every action lands in the audit log and, when
it came from an alert, as a comment on that alert (so it shows in the timeline of its incident).
"""
from __future__ import annotations

import fnmatch
import logging
import re
import socket
from datetime import datetime, timezone
from typing import Any

from . import db
from .config import Settings

log = logging.getLogger(__name__)

# action -> (states it applies to, the GraphQL field, what it is called afterwards)
ACTIONS: dict[str, tuple[tuple[str, ...], str, str]] = {
    "stop": (("RUNNING", "PAUSED"), "stop", "stopped"),
    "pause": (("RUNNING",), "pause", "paused"),
    "start": (("EXITED",), "start", "started"),
    "unpause": (("PAUSED",), "unpause", "resumed"),
}
HOLDING = ("stop", "pause")  # the ones that take a container out of service
LIST_Q = "{ docker { containers { id names image state status autoStart } } }"


class ContainerActionError(ValueError):
    """An action that is refused or failed, with a readable reason."""


def enabled(s: Settings) -> bool:
    return bool(s.unraid_container_actions)


def name_of(c: dict[str, Any]) -> str:
    return str((c.get("names") or ["?"])[0]).lstrip("/")


def never(s: Settings, name: str) -> str | None:
    """The pattern of the "never stop" list that protects ``name``, or None."""
    for pat in re.split(r"[,;\n]+", str(s.unraid_container_never or "")):
        pat = pat.strip()
        if pat and fnmatch.fnmatchcase(name.lower(), pat.lower()):
            return pat
    return None


def is_self(c: dict[str, Any], hostname: str | None = None) -> bool:
    """The container Looking Glass runs in: Docker gives a container the first 12 characters of its id as host name
    (unless you set one - then the "never stop" list is what protects it)."""
    host = (hostname if hostname is not None else socket.gethostname()).lower()
    cid = str(c.get("id") or "").rsplit(":", 1)[-1].lower()
    return len(host) >= 12 and bool(cid) and cid.startswith(host)


def check(s: Settings, c: dict[str, Any], action: str, hostname: str | None = None) -> None:
    """Raise ContainerActionError when ``action`` must not be done to container ``c``."""
    if action not in ACTIONS:
        raise ContainerActionError("Unknown action (stop, pause, start or unpause).")
    name, state = name_of(c), str(c.get("state") or "").upper()
    if action in HOLDING:
        if is_self(c, hostname):
            raise ContainerActionError(f"{name} is the container Looking Glass itself runs in - it will not {action} itself.")
        if pat := never(s, name):
            raise ContainerActionError(f"{name} is on the “never stop” list ({pat}): Settings › Blocking.")
    if state not in ACTIONS[action][0]:
        raise ContainerActionError(f"{name} is {state.lower() or 'in an unknown state'}: it cannot be {ACTIONS[action][2]}.")


def _explain(exc: Exception) -> str:
    text = str(exc)
    if re.search(r"forbidden|unauthori[sz]ed|permission|not allowed|access denied", text, re.I):
        return (f"Unraid refused it ({text[:200]}). The API key of this server may only read: give it the right to change "
                "Docker (Unraid web UI › Settings › Management Access › API Keys › edit the key: add the Docker permission "
                "“Update”, or give it the Admin role).")
    if re.search(r"Cannot query field|Unknown (field|type)", text, re.I):
        return f"This Unraid API version cannot do that ({text[:200]}). Update Unraid / the Unraid Connect plugin."
    return text[:400] or type(exc).__name__


async def held(sid: int) -> dict[str, Any]:
    """Containers of server ``sid`` that were stopped / paused from Looking Glass: name -> {action, by, at, reason}."""
    data = await db.get_snapshot(f"unraid:{sid}:held")
    return data if isinstance(data, dict) else {}


async def release(sid: int, running: list[str]) -> None:
    """The poller saw these containers running: they are no longer held (somebody started them, here or in Unraid)."""
    cur = await held(sid)
    if any(n in cur for n in running):
        await db.set_snapshot(f"unraid:{sid}:held", {k: v for k, v in cur.items() if k not in running})


async def run(s: Settings, sid: int, container: str, action: str, by: str | None = None, reason: str = "",
              alert_id: int | None = None, client: Any = None, hostname: str | None = None) -> dict[str, Any]:
    """Do ``action`` to ``container`` on Unraid server ``sid``. Returns the container as Unraid reports it afterwards.

    ``client``: an UnraidClient to use (tests); otherwise one is opened for this call."""
    if not enabled(s):
        raise ContainerActionError("Container actions are switched off: Settings › Blocking › Unraid: stop and pause containers.")
    if action not in ACTIONS:
        raise ContainerActionError("Unknown action (stop, pause, start or unpause).")
    container = str(container or "").strip().lstrip("/")
    server = await db.pool().fetchrow("SELECT * FROM unraid_servers WHERE id = $1", sid)
    if not server:
        raise ContainerActionError("That Unraid server does not exist (any more).")
    own = client is None
    if own:
        from .unraid import UnraidClient
        client = UnraidClient(dict(server))
    try:
        try:
            listed = ((await client.query(LIST_Q)).get("docker") or {}).get("containers") or []
        except Exception as exc:  # noqa: BLE001
            raise ContainerActionError(f"{server['name']} cannot be reached: {_explain(exc)}") from exc
        c = next((x for x in listed if name_of(x) == container), None)
        if c is None:
            raise ContainerActionError(f"{server['name']} has no container named {container}.")
        check(s, c, action, hostname)
        field = ACTIONS[action][1]
        try:
            data = await client.query(
                f"mutation($id: PrefixedID!) {{ docker {{ {field}(id: $id) {{ id names image state status }} }} }}",
                {"id": c["id"]})
        except Exception as exc:  # noqa: BLE001
            raise ContainerActionError(_explain(exc)) from exc
        after = ((data.get("docker") or {}).get(field)) or {}
    finally:
        if own:
            await client.close()
    done = ACTIONS[action][2]
    now = datetime.now(timezone.utc).isoformat()
    cur = await held(sid)
    if action in HOLDING:
        cur[container] = {"action": action, "by": by, "at": now, "reason": reason[:300], "alert_id": alert_id}
    else:
        cur.pop(container, None)
    await db.set_snapshot(f"unraid:{sid}:held", cur)
    # the Docker tab shows the new state at once, not at the next poll
    snap = await db.get_snapshot(f"unraid:{sid}:docker")
    if isinstance(snap, list) and after.get("state"):
        for x in snap:
            if isinstance(x, dict) and name_of(x) == container:
                x["state"] = after["state"]
                x["status"] = after.get("status") or x.get("status")
        await db.set_snapshot(f"unraid:{sid}:docker", snap)
    if alert_id:
        await db.pool().execute(
            "INSERT INTO alert_comments (alert_id, author, body) SELECT id, $2, $3 FROM alerts WHERE id = $1", alert_id, by,
            f"Container {container} on {server['name']} {done} from Looking Glass." + (f" {reason}" if reason else ""))
    log.warning("unraid %s: container %s %s by %s%s", server["name"], container, done, by or "?",
                f" (alert #{alert_id})" if alert_id else "")
    return {"ok": True, "server": server["name"], "container": container, "action": action, "done": done,
            "state": after.get("state"), "status": after.get("status")}
