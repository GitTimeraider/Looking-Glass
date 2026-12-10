"""Container changes (drift): remembers how every container is set up and tells you when that changes in a risky way
- it became privileged, got the Docker socket or a sensitive host folder, publishes a new port, moved to the host
network, runs as another user, lost its apparmor / seccomp profile - or simply runs another image.

Read from the Docker API of each Unraid server (Settings › Unraid servers › Docker API; the docker-socket-proxy needs
CONTAINERS=1). The first time a container is seen its setup is accepted as it is. Environment variables are compared
by name and a hash of the value: values are never stored.
"""
from __future__ import annotations

import fnmatch
import hashlib
import logging
from typing import Any

import httpx

from . import db
from .config import Settings
from .feature_config import lines

log = logging.getLogger(__name__)
ORDER = ("info", "low", "medium", "high", "critical")


def setup_of(insp: dict[str, Any]) -> dict[str, Any]:
    """Docker 'inspect' of a container -> the parts that are compared."""
    hc, cfg = insp.get("HostConfig") or {}, insp.get("Config") or {}
    ports = []
    for cport, binds in (hc.get("PortBindings") or {}).items():
        for b in binds or []:
            ports.append(f"{b.get('HostIp') or '0.0.0.0'}:{b.get('HostPort') or '?'}->{cport}")
    mounts = []
    for m in insp.get("Mounts") or []:
        src = m.get("Source") or m.get("Name") or ""
        mounts.append(f"{src}:{m.get('Destination') or ''}:{'rw' if m.get('RW', True) else 'ro'}")
    env = {}
    for e in cfg.get("Env") or []:
        k, _, v = str(e).partition("=")
        env[k] = hashlib.sha256(v.encode()).hexdigest()[:12]
    return {"image": cfg.get("Image") or "", "image_id": insp.get("Image") or "",
            "privileged": bool(hc.get("Privileged")),
            "capabilities": sorted(str(c).upper().removeprefix("CAP_") for c in hc.get("CapAdd") or []),
            "ports": sorted(ports), "mounts": sorted(mounts),
            "network": " ".join(x for x in (f"network={hc.get('NetworkMode') or 'default'}",
                                           f"pid={hc['PidMode']}" if hc.get("PidMode") else "",
                                           f"ipc={hc['IpcMode']}" if hc.get("IpcMode") in ("host",) else "") if x),
            "user": cfg.get("User") or "", "security options": sorted(str(x) for x in hc.get("SecurityOpt") or []),
            "environment": env}


def _sensitive(mount: str, sensitive: list[str]) -> bool:
    """Is the host side of this mount one of the sensitive folders (exactly), or the Docker socket?"""
    src = mount.split(":")[0].rstrip("/") or "/"
    return src.endswith("docker.sock") or any(src == (x.rstrip("/") or "/") for x in sensitive)


def compare(old: dict[str, Any], new: dict[str, Any], s: Settings) -> list[dict[str, Any]]:
    """What changed between the accepted setup and now: [{what, text, severity}]."""
    watch = set(lines(s.drift_watch))
    sensitive = lines(s.drift_sensitive_mounts)
    base = s.drift_severity
    out: list[dict[str, Any]] = []

    def add(what: str, text: str, sev: str = base, host: bool = False) -> None:
        # host: the change gives the container control over the server (the ATT&CK view reads it: "Escape to Host")
        out.append({"what": what, "text": text, "severity": sev, "host": host})
    if "privileged" in watch and old.get("privileged") != new.get("privileged"):
        if new.get("privileged"):
            add("privileged", "now runs privileged (full access to the host)", "high", True)
        else:
            add("privileged", "no longer runs privileged", "info")
    if "capabilities" in watch:
        added = sorted(set(new.get("capabilities") or []) - set(old.get("capabilities") or []))
        if added:
            risky = bool({"SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "ALL", "DAC_READ_SEARCH"} & set(added))
            add("capabilities", "added capabilities: " + ", ".join(added), "high" if risky else base, risky)
    if "ports" in watch:
        added = sorted(set(new.get("ports") or []) - set(old.get("ports") or []))
        gone = sorted(set(old.get("ports") or []) - set(new.get("ports") or []))
        if added:
            add("ports", "publishes new ports: " + ", ".join(added))
        elif gone:
            add("ports", "no longer publishes: " + ", ".join(gone), "info")
    if "mounts" in watch:
        added = sorted(set(new.get("mounts") or []) - set(old.get("mounts") or []))
        if added:
            hot = [m for m in added if _sensitive(m, sensitive)]
            add("mounts", "new host folders: " + ", ".join(added) + (" - sensitive: " + ", ".join(hot) if hot else ""),
                "high" if hot else base, bool(hot))
    if "network" in watch and old.get("network") != new.get("network"):
        host = "network=host" in (new.get("network") or "") or "pid=host" in (new.get("network") or "")
        add("network", f"network changed: {old.get('network') or '-'} → {new.get('network') or '-'}", "high" if host else base, host)
    if "user" in watch and old.get("user") != new.get("user"):
        root = (new.get("user") or "") in ("", "0", "root", "0:0")
        add("user", f"runs as another user: {old.get('user') or 'image default'} → {new.get('user') or 'image default'}",
            base if root else "info")
    if "security options" in watch and old.get("security options") != new.get("security options"):
        off = [o for o in new.get("security options") or [] if "unconfined" in o]
        add("security options", "security options changed: " + (", ".join(new.get("security options") or []) or "none"),
            "high" if off else base, bool(off))
    if "environment" in watch:
        o, n = old.get("environment") or {}, new.get("environment") or {}
        diff = sorted(k for k in set(o) | set(n) if o.get(k) != n.get(k))
        if diff:
            add("environment", "environment variables changed: " + ", ".join(diff[:20]), "info")
    if s.drift_image != "off" and (old.get("image_id") or old.get("image")) != (new.get("image_id") or new.get("image")):
        add("image", f"runs another image: {old.get('image') or '?'} → {new.get('image') or '?'}"
            if old.get("image") != new.get("image") else f"runs a new version of {new.get('image') or 'its image'}", s.drift_image)
    return out


def worst(changes: list[dict[str, Any]]) -> str:
    return max((c["severity"] for c in changes), key=lambda x: ORDER.index(x) if x in ORDER else 0, default="info")


class DriftWatch:
    def __init__(self, settings: Settings) -> None:
        self.s = settings

    async def inspect_all(self, docker_url: str) -> dict[str, dict[str, Any]]:
        out = {}
        async with httpx.AsyncClient(base_url=docker_url.rstrip("/"), timeout=httpx.Timeout(20.0, connect=5.0)) as c:
            r = await c.get("/containers/json", params={"all": "1"})
            r.raise_for_status()
            for ctr in r.json():
                name = str((ctr.get("Names") or ["?"])[0]).lstrip("/")
                ri = await c.get(f"/containers/{ctr.get('Id')}/json")
                if ri.status_code == 404:
                    continue  # removed meanwhile
                ri.raise_for_status()
                out[name] = setup_of(ri.json())
        return out

    async def run_once(self) -> dict[str, Any]:
        from .detections import raise_alert
        s, pool = self.s, db.pool()
        ignore = [p.lower() for p in lines(s.drift_ignore)]
        status: dict[str, Any] = {}
        changed = 0
        for srv in await pool.fetch("SELECT id, name, docker_url FROM unraid_servers WHERE enabled ORDER BY id"):
            if not srv["docker_url"]:
                status[srv["name"]] = "no Docker API set up (Settings › Unraid servers)"
                continue
            try:
                now = await self.inspect_all(srv["docker_url"])
            except (httpx.HTTPError, ValueError) as exc:
                hint = " - the docker-socket-proxy needs CONTAINERS=1" if isinstance(exc, httpx.HTTPStatusError) and \
                    exc.response.status_code == 403 else ""
                status[srv["name"]] = f"{type(exc).__name__}: {exc}"[:300] + hint
                continue
            status[srv["name"]] = "ok"
            known = {r["name"]: dict(r) for r in await pool.fetch("SELECT * FROM container_baseline WHERE server_id = $1", srv["id"])}
            first_run = not known
            for name, cur in now.items():
                if any(fnmatch.fnmatch(name.lower(), p) for p in ignore):
                    continue
                row = known.get(name)
                where = f"{name} on {srv['name']}"
                if row is None:
                    await pool.execute("INSERT INTO container_baseline (server_id, name, accepted, current) VALUES ($1, $2, $3, $3) "
                                       "ON CONFLICT DO NOTHING", srv["id"], name, cur)
                    if not first_run and s.drift_new_container != "off" and s.drift_alerts:
                        risky = compare({"privileged": False, "capabilities": [], "ports": [], "mounts": [], "network": cur["network"],
                                         "user": cur["user"], "security options": cur["security options"], "environment": cur["environment"],
                                         "image": cur["image"], "image_id": cur["image_id"]}, cur, s)
                        await raise_alert("container_new", s.drift_new_container, f"New container {where}", f"{srv['id']}:{name}",
                                          f"Image {cur['image']}." + ("\n" + "\n".join("• " + c["text"] for c in risky) if risky else "") +
                                          "\n\nYou added it? Nothing to do. Otherwise look at Unraid › Docker.",
                                          data={"server": srv["name"], "container": name}, mode="max")
                    continue
                changes = compare(row["accepted"] or {}, cur, s)
                if not changes:
                    if row.get("changes"):
                        await pool.execute("UPDATE container_baseline SET current = $3, changes = NULL, changed_at = NULL, seen_at = now() "
                                           "WHERE server_id = $1 AND name = $2", srv["id"], name, cur)
                    else:
                        await pool.execute("UPDATE container_baseline SET seen_at = now() WHERE server_id = $1 AND name = $2",
                                           srv["id"], name)
                    continue
                changed += 1
                sig = hashlib.sha256(repr(sorted(c["text"] for c in changes)).encode()).hexdigest()[:16]
                if s.drift_alerts:
                    await raise_alert(
                        "container_drift", worst(changes), f"Container {where} changed: " + ", ".join(dict.fromkeys(c["what"] for c in changes)),
                        f"{srv['id']}:{name}:{sig}", "\n".join(f"• {c['text']}" for c in changes) +
                        "\n\nYou changed it yourself (Unraid › Docker › the container › Edit, or an update)? Accept it under "
                        "Systems & devices › Unraid › Container changes. Otherwise find out who did: a privileged container, the "
                        "Docker socket or a host folder gives the container control over the server.",
                        data={"server": srv["name"], "container": name, "changes": changes}, mode="max")
                auto = s.drift_auto_accept_hours
                # without alerts the page is the only place a change shows: it stays there until accepted
                due = (auto == 0 and s.drift_alerts) or (auto > 0 and row.get("changed_at") and (await pool.fetchval(
                    "SELECT now() - $1::timestamptz > make_interval(hours => $2)", row["changed_at"], auto)))
                if due:
                    await pool.execute("UPDATE container_baseline SET accepted = $3, current = $3, changes = NULL, changed_at = NULL, "
                                       "seen_at = now() WHERE server_id = $1 AND name = $2", srv["id"], name, cur)
                else:
                    await pool.execute("UPDATE container_baseline SET current = $3, changes = $4, changed_at = coalesce(changed_at, now()), "
                                       "seen_at = now() WHERE server_id = $1 AND name = $2", srv["id"], name, cur, changes)
            gone = [n for n in known if n not in now]
            if gone:
                await pool.execute("DELETE FROM container_baseline WHERE server_id = $1 AND name = ANY($2::text[])", srv["id"], gone)
        await db.kv_set("drift:status", status)
        return {"servers": status, "changed": changed}


async def accept(server_id: int, name: str | None = None) -> int:
    """Accept the current setup of one container (or all of a server) as the new normal."""
    rows = await db.pool().fetch(
        "UPDATE container_baseline SET accepted = coalesce(current, accepted), changes = NULL, changed_at = NULL "
        "WHERE server_id = $1 AND ($2::text IS NULL OR name = $2) AND changes IS NOT NULL RETURNING name", server_id, name)
    return len(rows)
