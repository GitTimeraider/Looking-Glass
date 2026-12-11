"""Blocking addresses in OPNsense: from an alert (Alerts › Block…), by hand (Detection & response › Blocked addresses) or
automatically for the worst alerts (Settings › Blocking).

Looking Glass fills one OPNsense alias of type "External (advanced)" through the alias_util API (add / delete /
list) and never touches your rules: you use the alias in a block rule yourself. The ``blocks`` table is the truth -
every minute the alias is compared with it: missing active blocks are added again (OPNsense empties an External
alias on a reboot), expired ones are taken out. Addresses in the alias that Looking Glass did not put there are left
alone.

Safety: the address of the browser that asks, OPNsense itself, loopback / link-local addresses and the "Never block"
list are refused; internal devices only by hand with ``allow_internal`` (the Alerts page warns first); automatic
blocks only ever hit internet addresses.

More places (Settings › Blocking › "Where a block is put"): next to the alias a block can become a CrowdSec decision
(Local API, machine login - every bouncer then refuses the address) and, for an internal device with a known MAC, a
UniFi client block. Each extra place keeps its own state in ``blocks.targets`` and is tried again every minute until
it worked; an unblock takes the address out of all of them.

Quarantine (``kind = 'quarantine'``) is the same mechanism with a second alias (``quarantine_alias``) that you use in
a block rule on your internal interfaces: it cuts one of your own devices off. Only internal addresses, never the
ones on "Never quarantine", automatically only when you switch that on.
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import re
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import quote, urlsplit

import httpx

from . import db
from .config import Settings
from .parsers.common import is_internal_ip, parse_networks

log = logging.getLogger(__name__)

SEVERITIES = ["info", "low", "medium", "high", "critical"]


class BlockError(ValueError):
    """A block that is refused, with a readable reason."""


def normalise(value: Any) -> str:
    """'203.0.113.7' / '203.0.113.0/24' / '2001:db8::1' -> canonical text; BlockError when it is neither."""
    text = str(value or "").strip()
    try:
        if "/" in text:
            net = ipaddress.ip_network(text, strict=False)
            return str(net.network_address) if net.num_addresses == 1 else str(net)
        return str(ipaddress.ip_address(text))
    except ValueError as exc:
        raise BlockError(f"'{text}' is not an IP address or network") from exc


def _net(text: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    return ipaddress.ip_network(text, strict=False)


def opnsense_addresses(s: Settings) -> list[str]:
    """OPNsense's own address as far as Looking Glass knows it (the API URL)."""
    host = urlsplit(s.opnsense_url or "").hostname
    try:
        return [str(ipaddress.ip_address(host))] if host else []
    except ValueError:
        return []


def check(s: Settings, address: str, client_ip: str | None = None, allow_internal: bool = False) -> None:
    """Raise BlockError when ``address`` must not be blocked."""
    net = _net(address)
    if net.is_loopback or net.is_link_local or net.is_multicast or net.is_unspecified:
        raise BlockError(f"{address} is a loopback / link-local / multicast address - blocking it makes no sense")
    if net.num_addresses > (1 << 16 if net.version == 4 else 1 << 80):
        raise BlockError(f"{address} is too large a network (at most a /16 for IPv4, /48 for IPv6)")
    try:
        client = ipaddress.ip_address(client_ip) if client_ip else None
    except ValueError:
        client = None
    if client is not None and client in net:
        raise BlockError(f"{address} contains the address you are using right now ({client_ip}) - you would "
                         "lock yourself out")
    for own in opnsense_addresses(s):
        if ipaddress.ip_address(own) in net:
            raise BlockError(f"{address} contains OPNsense itself ({own})")
    for never in parse_networks(s.block_never):
        if net.version == never.version and (net.subnet_of(never) or never.subnet_of(net)):
            raise BlockError(f"{address} is on your 'Never block' list ({never}) - Settings › Blocking")
    extra = parse_networks(s.internal_networks)
    if is_internal_ip(str(net.network_address), extra) and not allow_internal:
        raise BlockError(f"{address} is an internal address. Blocking it only cuts the device off when the alias is "
                         "also used in a rule on its own interface - confirm to block it anyway.")


# ------------------------------------------------------------------ OPNsense ---
class Alias:
    """The alias_util calls on one OPNsense alias."""

    def __init__(self, s: Settings, client: Any = None) -> None:
        self.s, self.name = s, s.block_alias.strip()
        self._client = client

    async def _api(self):
        if self._client is None:
            from .opnsense import OPNsenseClient
            self._client = OPNsenseClient(self.s)
            self._own = True
        return self._client

    async def close(self) -> None:
        if getattr(self, "_own", False) and self._client is not None:
            await self._client.close()

    async def info(self) -> dict[str, Any]:
        """Whether the alias exists and its type (the API user's privileges are checked on the way)."""
        api = await self._api()
        res = await api.get(f"firewall/alias/getAliasUUID/{quote(self.name)}")
        uuid = (res or {}).get("uuid") if isinstance(res, dict) else None
        if not uuid:
            return {"exists": False}
        item = ((await api.get(f"firewall/alias/getItem/{uuid}")) or {}).get("alias") or {}
        types = item.get("type") or {}
        kind = next((k for k, v in types.items() if isinstance(v, dict) and str(v.get("selected")) == "1"), None) \
            if isinstance(types, dict) else str(types)
        return {"exists": True, "uuid": uuid, "type": kind, "enabled": str(item.get("enabled", "1")) == "1"}

    async def list(self) -> set[str]:
        api = await self._api()
        res = await api.get(f"firewall/alias_util/list/{quote(self.name)}")
        rows = (res or {}).get("rows", []) if isinstance(res, dict) else []
        out = set()
        for r in rows:
            value = r.get("ip") if isinstance(r, dict) else r
            try:
                out.add(normalise(value))
            except BlockError:
                continue
        return out

    async def add(self, address: str) -> None:
        api = await self._api()
        res = await api.post(f"firewall/alias_util/add/{quote(self.name)}", {"address": address})
        if isinstance(res, dict) and str(res.get("status", "done")).lower() not in ("done", "ok"):
            raise BlockError(f"OPNsense did not add {address}: {res}")

    async def delete(self, address: str) -> None:
        api = await self._api()
        res = await api.post(f"firewall/alias_util/delete/{quote(self.name)}", {"address": address})
        if isinstance(res, dict) and str(res.get("status", "done")).lower() not in ("done", "ok"):
            raise BlockError(f"OPNsense did not remove {address}: {res}")


def _err(exc: Exception) -> str:
    from .opnsense import ApiError
    if isinstance(exc, ApiError) and exc.status == 403:
        return "OPNsense refused (HTTP 403): give the API user the privilege 'Firewall: Alias: Edit'"
    if isinstance(exc, ApiError) and exc.status == 404:
        return "OPNsense does not know this alias call (HTTP 404) - is the alias name right?"
    return f"{type(exc).__name__}: {exc}"[:300]


# ------------------------------------------------------------ extra targets ---
TARGETS = ("opnsense", "crowdsec", "unifi")
CROWDSEC_ORIGIN = "lookingglass"
CROWDSEC_SCENARIO = "lookingglass/block"


def targets(s: Settings) -> list[str]:
    """The ticked places of Settings › Blocking, in a fixed order ('opnsense' when nothing valid is ticked)."""
    wanted = {p.strip().lower() for p in re.split(r"[,;\s]+", str(getattr(s, "block_targets", "") or ""))}
    return [t for t in TARGETS if t in wanted] or ["opnsense"]


def uses_alias(s: Settings, kind: str = "block") -> bool:
    """Whether this kind of block goes into an OPNsense alias (a quarantine always does - it IS the alias)."""
    if kind == "quarantine":
        return bool(str(getattr(s, "quarantine_alias", "") or "").strip()) and s.opnsense_enabled
    return "opnsense" in targets(s) and bool(s.block_alias.strip()) and s.opnsense_enabled


def configured(s: Settings, kind: str = "block") -> bool:
    if kind == "quarantine":
        return uses_alias(s, kind)
    return uses_alias(s) or ("crowdsec" in targets(s) and crowdsec_ready(s))


def crowdsec_ready(s: Settings) -> bool:
    return bool(s.crowdsec_lapi_url and s.crowdsec_lapi_machine and s.crowdsec_lapi_password)


def extra_targets(s: Settings, row: dict[str, Any]) -> list[str]:
    """The places next to the alias this block belongs in: CrowdSec for internet addresses that are blocked (not
    quarantined), UniFi when the device's MAC address is known."""
    out = []
    wanted = targets(s)
    internal = is_internal_ip(str(row["ip"]).split("/")[0], parse_networks(s.internal_networks))
    if "crowdsec" in wanted and row.get("kind", "block") == "block" and not internal:
        out.append("crowdsec")
    if "unifi" in wanted and row.get("mac"):
        out.append("unifi")
    return out


def crowdsec_duration(expires: datetime | None, now: datetime | None = None) -> str:
    """What is left of the block as a Go duration; 'until removed' = ten years (CrowdSec has no endless decision)."""
    if expires is None:
        return "87600h"
    left = int((expires - (now or datetime.now(timezone.utc))).total_seconds())
    return f"{max(left, 60)}s"


def crowdsec_alert(address: str, duration: str, kind: str = "ban", reason: str = "", now: datetime | None = None) -> dict[str, Any]:
    """The alert-with-a-decision that ``cscli decisions add`` sends to POST /v1/alerts."""
    scope = "Range" if "/" in address else "Ip"
    stamp = (now or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")
    text = f"Looking Glass: {reason}"[:240] if reason else "blocked by Looking Glass"
    return {
        "capacity": 0, "events": [], "events_count": 1, "leakspeed": "0", "message": text,
        "scenario": CROWDSEC_SCENARIO, "scenario_hash": "", "scenario_version": "", "simulated": False,
        "remediation": True, "start_at": stamp, "stop_at": stamp, "created_at": stamp,
        "source": {"scope": scope, "value": address, "ip": address if scope == "Ip" else "",
                   "range": address if scope == "Range" else "", "as_name": "", "as_number": "", "cn": ""},
        "decisions": [{"duration": duration, "scope": scope, "value": address, "type": kind,
                       "scenario": CROWDSEC_SCENARIO, "origin": CROWDSEC_ORIGIN}],
    }


class Extra:
    """The calls to CrowdSec and UniFi; one object per sync round so each API is logged in to once."""

    def __init__(self, s: Settings) -> None:
        self.s = s
        self._lapi: Any = None
        self._unifi: Any = None

    async def close(self) -> None:
        for c in (self._lapi, self._unifi):
            if c is not None:
                try:
                    await c.close()
                except Exception:  # noqa: BLE001
                    pass

    async def lapi(self):
        if not crowdsec_ready(self.s):
            raise BlockError("CrowdSec: needs the Local API URL and the machine login (Settings › SWAG & CrowdSec) - "
                             "a bouncer key can only read")
        if self._lapi is None:
            from .crowdsec_lapi import LapiClient
            self._lapi = LapiClient(self.s)
        return self._lapi

    async def unifi(self):
        if not self.s.unifi_enabled:
            raise BlockError("UniFi is not connected (Settings › UniFi)")
        if self._unifi is None:
            from .unifi import UnifiClient
            c = UnifiClient(self.s)
            try:
                await c.connect()
            except Exception:
                await c.close()
                raise
            self._unifi = c
        if not self._unifi.legacy:
            raise BlockError("UniFi: blocking a client needs the classic API - enter a local username / password "
                             "under Settings › UniFi (the integration API key alone cannot block)")
        return self._unifi

    async def add(self, target: str, row: dict[str, Any]) -> None:
        if target == "crowdsec":
            api = await self.lapi()
            kind = self.s.block_crowdsec_type if self.s.block_crowdsec_type in ("ban", "captcha") else "ban"
            expires = row.get("expires_at")
            if isinstance(expires, str):
                expires = datetime.fromisoformat(expires)
            # a fresh decision each time: an older one of ours for the same address goes first, so the end time is
            # the block's and not the sum of two
            await api.machine_request("DELETE", "/v1/decisions", self._filter(row["ip"]))
            await api.machine_json("POST", "/v1/alerts", [crowdsec_alert(row["ip"], crowdsec_duration(expires), kind,
                                                                         row.get("reason") or "")])
        elif target == "unifi":
            api = await self.unifi()
            await api.legacy_get("cmd/stamgr", {"cmd": "block-sta", "mac": row["mac"].lower()})

    async def delete(self, target: str, row: dict[str, Any]) -> None:
        if target == "crowdsec":
            api = await self.lapi()
            await api.machine_request("DELETE", "/v1/decisions", self._filter(row["ip"]))
        elif target == "unifi":
            api = await self.unifi()
            await api.legacy_get("cmd/stamgr", {"cmd": "unblock-sta", "mac": row["mac"].lower()})

    @staticmethod
    def _filter(address: str) -> dict[str, Any]:
        # only the decisions Looking Glass made: a ban of CrowdSec itself for the same address stays
        return {"range" if "/" in address else "ip": address, "origin": CROWDSEC_ORIGIN}


def _target_err(exc: Exception) -> str:
    text = str(exc) if isinstance(exc, BlockError) else f"{type(exc).__name__}: {exc}"
    return text[:300]


async def apply_targets(s: Settings, row: dict[str, Any], extra: Extra | None = None, undo: bool = False) -> dict[str, Any]:
    """Put one block in (``undo``: take it out of) its extra places; what happened is stored in ``blocks.targets``
    and returned. Places that already are in the wanted state are skipped."""
    state = dict(row.get("targets") or {})
    wanted = [t for t in state if (state[t] or {}).get("ok")] if undo else extra_targets(s, row)
    todo = [t for t in wanted if undo or not (state.get(t) or {}).get("ok")]
    if not todo:
        return state
    own = extra is None
    extra = extra or Extra(s)
    try:
        for t in todo:
            now = datetime.now(timezone.utc).isoformat()
            try:
                await (extra.delete(t, row) if undo else extra.add(t, row))
                state[t] = {"ok": not undo, "at": now, **({"removed": True} if undo else {})}
            except Exception as exc:  # noqa: BLE001 - kept in the row, the sync loop tries again
                state[t] = {**(state.get(t) or {}), "ok": bool(undo), "error": _target_err(exc), "at": now}
                log.warning("%s %s in %s: %s", "unblock" if undo else "block", row["ip"], t, _target_err(exc))
    finally:
        if own:
            await extra.close()
    await db.pool().execute("UPDATE blocks SET targets = $2 WHERE id = $1", row["id"], state)
    return state


def never_quarantine(s: Settings, address: str, mac: str | None) -> bool:
    net = _net(address)
    for item in re.split(r"[,;\n]+", str(getattr(s, "quarantine_never", "") or "")):
        item = item.strip().lower()
        if not item:
            continue
        if mac and item.replace("-", ":") == mac.lower():
            return True
        try:
            never = ipaddress.ip_network(item, strict=False)
        except ValueError:
            continue
        if never.version == net.version and (net.subnet_of(never) or never.subnet_of(net)):
            return True
    return False


async def mac_of(address: str) -> str | None:
    """The MAC address of the device that has this (single) address, when Looking Glass knows it."""
    if "/" in address:
        return None
    return await db.pool().fetchval(
        "SELECT mac FROM devices WHERE ip = $1::inet OR $1::inet = ANY(ips) ORDER BY (ip = $1::inet) DESC, last_seen DESC "
        "LIMIT 1", address)


def _alias(s: Settings, kind: str = "block") -> "Alias":
    alias = Alias(s)
    if kind == "quarantine":
        alias.name = str(s.quarantine_alias).strip()
    return alias


# ------------------------------------------------------------------- blocks ---
OUT_SQL = ("SELECT id, host(ip) || CASE WHEN masklen(ip) IN (32, 128) THEN '' ELSE '/' || masklen(ip) END AS ip, "
           "created_at, expires_at, created_by, reason, alert_id, auto, status, removed_at, removed_by, in_alias, "
           "synced_at, last_error, kind, mac, targets FROM blocks")


async def active_for(ips: list[str]) -> dict[str, dict[str, Any]]:
    """The active block that covers each of these addresses (the Alerts page shows "blocked until …")."""
    if not ips:
        return {}
    rows = await db.pool().fetch(
        "SELECT host(x) AS addr, b.id, b.expires_at, b.auto, b.kind FROM unnest($1::inet[]) x JOIN blocks b ON x <<= b.ip "
        "WHERE b.status = 'active' ORDER BY (b.kind = 'quarantine')", ips)
    return {r["addr"]: db.jsonable({"id": r["id"], "expires_at": r["expires_at"], "auto": r["auto"], "kind": r["kind"]})
            for r in rows}


async def create(s: Settings, address: str, hours: float | None, reason: str = "", by: str | None = None,
                 alert_id: int | None = None, auto: bool = False, client_ip: str | None = None,
                 allow_internal: bool = False, kind: str = "block") -> dict[str, Any]:
    """Store a block (or a quarantine) and put it in its places right away. An address that is already blocked gets
    the later end."""
    kind = "quarantine" if kind == "quarantine" else "block"
    if kind == "quarantine":
        if not str(s.quarantine_alias or "").strip():
            raise BlockError("Quarantine is not set up: enter the second OPNsense alias under Settings › Blocking")
        if not s.opnsense_enabled:
            raise BlockError("OPNsense is not connected (Settings › OPNsense)")
    elif not configured(s):
        if "opnsense" in targets(s) and not s.block_alias.strip():
            raise BlockError("Blocking is not set up: enter the OPNsense alias under Settings › Blocking")
        if "opnsense" in targets(s) and not s.opnsense_enabled:
            raise BlockError("OPNsense is not connected (Settings › OPNsense)")
        raise BlockError("Blocking is not set up: no place to put a block works (Settings › Blocking)")
    address = normalise(address)
    internal = is_internal_ip(address.split("/")[0], parse_networks(s.internal_networks))
    if kind == "quarantine" and not internal:
        raise BlockError(f"{address} is not an internal address: quarantine is for your own devices - block it instead")
    check(s, address, client_ip, allow_internal or kind == "quarantine")
    pool = db.pool()
    mac = await mac_of(address) if internal else None
    if kind == "quarantine" and never_quarantine(s, address, mac):
        raise BlockError(f"{address} is on your 'Never quarantine' list - Settings › Blocking")
    expires = datetime.now(timezone.utc) + timedelta(hours=hours) if hours and hours > 0 else None
    row = await pool.fetchrow("SELECT id, expires_at FROM blocks WHERE ip = $1::inet AND kind = $2 AND status = 'active'",
                              address, kind)
    if row:
        if row["expires_at"] is not None and (expires is None or expires > row["expires_at"]):
            # the end moved: the CrowdSec decision carries the old one, so it is made again
            await pool.execute("UPDATE blocks SET expires_at = $2, targets = targets - 'crowdsec' WHERE id = $1",
                               row["id"], expires)
        bid = row["id"]
    else:
        bid = await pool.fetchval(
            "INSERT INTO blocks (ip, expires_at, created_by, reason, alert_id, auto, kind, mac) "
            "VALUES ($1::inet, $2, $3, $4, $5, $6, $7, $8) RETURNING id",
            address, expires, by, (reason or "")[:500] or None, alert_id, auto, kind, mac)
    if uses_alias(s, kind):
        alias = _alias(s, kind)
        try:
            await alias.add(address)
            await pool.execute("UPDATE blocks SET in_alias = true, synced_at = now(), last_error = NULL WHERE id = $1", bid)
        except Exception as exc:  # noqa: BLE001 - kept: the sync loop tries again every minute
            await pool.execute("UPDATE blocks SET in_alias = false, last_error = $2 WHERE id = $1", bid, _err(exc))
            log.warning("block %s: %s", address, _err(exc))
        finally:
            await alias.close()
    await apply_targets(s, dict(await pool.fetchrow(f"{OUT_SQL} WHERE id = $1", bid)))
    log.warning("%s %s%s by %s%s", "QUARANTINED" if kind == "quarantine" else "BLOCKED", address,
                f" until {expires:%Y-%m-%d %H:%M} UTC" if expires else "", by or "?",
                f" (alert #{alert_id})" if alert_id else "")
    return db.jsonable(dict(await pool.fetchrow(f"{OUT_SQL} WHERE id = $1", bid)))


async def remove(s: Settings, bid: int, by: str | None = None) -> dict[str, Any]:
    pool = db.pool()
    row = await pool.fetchrow(f"{OUT_SQL} WHERE id = $1", bid)
    if not row:
        raise BlockError(f"block #{bid} does not exist")
    if row["status"] == "active":
        await pool.execute("UPDATE blocks SET status = 'removed', removed_at = now(), removed_by = $2 WHERE id = $1",
                           bid, by)
        if uses_alias(s, row["kind"]):
            alias = _alias(s, row["kind"])
            try:
                await alias.delete(row["ip"])
                await pool.execute("UPDATE blocks SET in_alias = false, synced_at = now(), last_error = NULL WHERE id = $1", bid)
            except Exception as exc:  # noqa: BLE001 - the sync loop takes it out later
                await pool.execute("UPDATE blocks SET last_error = $2 WHERE id = $1", bid, _err(exc))
            finally:
                await alias.close()
        await apply_targets(s, dict(row), undo=True)
        log.warning("%s %s by %s", "RELEASED" if row["kind"] == "quarantine" else "UNBLOCKED", row["ip"], by or "?")
    return db.jsonable(dict(await pool.fetchrow(f"{OUT_SQL} WHERE id = $1", bid)))


async def listing(limit: int = 300) -> dict[str, Any]:
    rows = await db.pool().fetch(
        f"{OUT_SQL} ORDER BY (status = 'active') DESC, created_at DESC LIMIT $1", limit)
    return {"blocks": db.records(rows), "state": await db.get_snapshot("block_sync")}


# ---------------------------------------------------------------- sync loop ---
async def _sync_alias(s: Settings, alias: Any, kind: str, state: dict[str, Any]) -> None:
    """Make one alias match the active blocks of its kind; what was done goes into ``state``."""
    pool = db.pool()
    info = await alias.info()
    state.update(info=info)
    if not info.get("exists"):
        raise BlockError(f"OPNsense has no alias '{state['alias']}': create it under Firewall › Aliases "
                         "(type External (advanced))")
    present = await alias.list()
    active = {r["ip"]: r["id"] for r in await pool.fetch(f"{OUT_SQL} WHERE status = 'active' AND kind = $1", kind)}
    # ours that ended: every address a block of Looking Glass ever put there and no active block covers now
    ended = {r["ip"] for r in await pool.fetch(
        f"{OUT_SQL} WHERE status <> 'active' AND kind = $1 AND removed_at > now() - interval '30 days'", kind)}
    added, removed, failed = [], [], []
    for ip, bid in active.items():
        if ip in present:
            continue
        try:
            await alias.add(ip)
            added.append(ip)
        except Exception as exc:  # noqa: BLE001
            failed.append(ip)
            await pool.execute("UPDATE blocks SET in_alias = false, last_error = $2 WHERE id = $1", bid, _err(exc))
    for ip in (ended & present) - set(active):
        try:
            await alias.delete(ip)
            removed.append(ip)
        except Exception as exc:  # noqa: BLE001
            failed.append(ip)
            log.warning("unblock %s: %s", ip, _err(exc))
    ok_ids = [bid for ip, bid in active.items() if ip not in failed]
    await pool.execute("UPDATE blocks SET in_alias = true, synced_at = now(), last_error = NULL "
                       "WHERE id = ANY($1::bigint[])", ok_ids)
    await pool.execute("UPDATE blocks SET in_alias = false WHERE status <> 'active' AND in_alias AND kind = $1", kind)
    state.update(added=added, removed=removed, failed=failed, active=len(active), in_alias=len(present),
                 foreign=len(present - set(active) - ended))
    if info.get("type") and info["type"] not in ("external", "urltable", "host", "network"):
        state["warning"] = f"The alias type is '{info['type']}': use External (advanced)."
    elif info.get("type") in ("host", "network"):
        state["warning"] = ("The alias is of type Host(s) / Network(s): OPNsense resets it to its configured "
                            "content on every filter reload. Use the type External (advanced).")
    if added or removed:
        log.info("%s sync: %d added, %d removed", kind, len(added), len(removed))


async def sync_targets(s: Settings) -> dict[str, Any]:
    """CrowdSec / UniFi: try what did not work yet, take out what ended. Returns counts per place."""
    pool = db.pool()
    out: dict[str, Any] = {}
    active = [dict(r) for r in await pool.fetch(f"{OUT_SQL} WHERE status = 'active'")]
    ended = [dict(r) for r in await pool.fetch(
        f"{OUT_SQL} WHERE status <> 'active' AND removed_at > now() - interval '30 days' AND EXISTS "
        "(SELECT 1 FROM jsonb_each(targets) t WHERE t.value->>'ok' = 'true')")]
    todo = [r for r in active if any(not (r["targets"].get(t) or {}).get("ok") for t in extra_targets(s, r))]
    if todo or ended:
        extra = Extra(s)
        try:
            for r in todo:
                await apply_targets(s, r, extra)
            for r in ended:
                await apply_targets(s, r, extra, undo=True)
        finally:
            await extra.close()
        active = [dict(r) for r in await pool.fetch(f"{OUT_SQL} WHERE status = 'active'")]
    for t in targets(s):
        if t == "opnsense":
            continue
        rows = [r for r in active if t in extra_targets(s, r)]
        bad = [r for r in rows if not (r["targets"].get(t) or {}).get("ok")]
        out[t] = {"active": len(rows), "failed": len(bad),
                  **({"error": (bad[0]["targets"].get(t) or {}).get("error")} if bad else {})}
    return out


async def sync_once(s: Settings, alias: Alias | None = None) -> dict[str, Any]:
    """Expire old blocks, make the aliases and the extra places match the table; returns what was done (also stored
    as snapshot)."""
    pool = db.pool()
    expired = await pool.fetch(
        "UPDATE blocks SET status = 'expired', removed_at = now(), removed_by = 'expired' "
        "WHERE status = 'active' AND expires_at IS NOT NULL AND expires_at <= now() RETURNING host(ip) ip")
    if expired:
        log.info("block sync: %d expired", len(expired))
    state: dict[str, Any] = {"at": datetime.now(timezone.utc).isoformat(), "alias": s.block_alias.strip(),
                             "places": targets(s)}
    if "opnsense" not in targets(s):
        state["skipped"] = "OPNsense is not ticked under Settings › Blocking › 'Internet addresses and own devices: where a block is put'"
    elif not state["alias"] or not s.opnsense_enabled:
        state["error"] = "Blocking is off (Settings › Blocking)" if not state["alias"] else "OPNsense is not connected"
    else:
        own = alias is None
        alias = alias or Alias(s)
        try:
            await _sync_alias(s, alias, "block", state)
        except Exception as exc:  # noqa: BLE001
            state["error"] = _err(exc) if not isinstance(exc, BlockError) else str(exc)
        finally:
            if own:
                await alias.close()
    if uses_alias(s, "quarantine"):
        q: dict[str, Any] = {"alias": str(s.quarantine_alias).strip()}
        qa = _alias(s, "quarantine")
        try:
            await _sync_alias(s, qa, "quarantine", q)
        except Exception as exc:  # noqa: BLE001
            q["error"] = _err(exc) if not isinstance(exc, BlockError) else str(exc)
        finally:
            await qa.close()
        state["quarantine"] = q
    try:
        state["targets"] = await sync_targets(s)
    except Exception as exc:  # noqa: BLE001
        log.exception("block targets")
        state["targets"] = {"error": _target_err(exc)}
    await db.set_snapshot("block_sync", state)
    return state


async def auto_block(s: Settings) -> list[str]:
    """Block the internet source of every new open alert of ``block_auto_severity`` or worse (once per alert)."""
    if not (s.block_auto and configured(s)):
        return []
    level = SEVERITIES.index(s.block_auto_severity if s.block_auto_severity in SEVERITIES else "critical")
    rows = await db.pool().fetch(
        "SELECT id, rule, severity, title, host(src_ip) ip FROM alerts WHERE status = 'open' AND src_ip IS NOT NULL "
        "AND severity = ANY($1::text[]) AND last_seen > now() - interval '30 minutes' "
        "AND NOT coalesce(data ? 'auto_block', false) ORDER BY id", SEVERITIES[level:])
    extra = parse_networks(s.internal_networks)
    done = []
    for r in rows:
        note: dict[str, Any] = {"at": datetime.now(timezone.utc).isoformat()}
        if is_internal_ip(r["ip"], extra):
            note["skipped"] = "internal address"
        else:
            try:
                b = await create(s, r["ip"], s.block_auto_hours, f"automatic: [{r['severity']}] {r['title']}"[:500],
                                 by="auto", alert_id=r["id"], auto=True)
                note["block"] = b["id"]
                done.append(r["ip"])
            except BlockError as exc:
                note["skipped"] = str(exc)
        await db.pool().execute("UPDATE alerts SET data = coalesce(data, '{}'::jsonb) || jsonb_build_object('auto_block', $2::jsonb) "
                                "WHERE id = $1", r["id"], note)
    return done


async def auto_quarantine(s: Settings) -> list[str]:
    """Quarantine the internal device behind every new open alert of ``quarantine_auto_severity`` or worse, when
    Settings › Blocking › "Quarantine automatically" is on (once per alert)."""
    if not (getattr(s, "quarantine_auto", False) and uses_alias(s, "quarantine")):
        return []
    level = SEVERITIES.index(s.quarantine_auto_severity if s.quarantine_auto_severity in SEVERITIES else "critical")
    rules = [r.strip() for r in re.split(r"[,;\n]+", str(s.quarantine_auto_rules or "")) if r.strip()]
    rows = await db.pool().fetch(
        "SELECT id, rule, severity, title, host(src_ip) ip FROM alerts WHERE status = 'open' AND src_ip IS NOT NULL "
        "AND severity = ANY($1::text[]) AND last_seen > now() - interval '30 minutes' "
        "AND ($2::text[] = '{}' OR rule = ANY($2::text[])) "
        "AND NOT coalesce(data ? 'auto_quarantine', false) ORDER BY id", SEVERITIES[level:], rules)
    extra = parse_networks(s.internal_networks)
    done = []
    for r in rows:
        if not is_internal_ip(r["ip"], extra):
            continue  # an internet source: that is what automatic blocking is for
        note: dict[str, Any] = {"at": datetime.now(timezone.utc).isoformat()}
        try:
            b = await create(s, r["ip"], s.quarantine_hours, f"automatic: [{r['severity']}] {r['title']}"[:500],
                             by="auto", alert_id=r["id"], auto=True, kind="quarantine")
            note["block"] = b["id"]
            done.append(r["ip"])
        except BlockError as exc:
            note["skipped"] = str(exc)
        await db.pool().execute("UPDATE alerts SET data = coalesce(data, '{}'::jsonb) || jsonb_build_object('auto_quarantine', $2::jsonb) "
                                "WHERE id = $1", r["id"], note)
    return done


async def loop(s: Settings) -> None:
    await asyncio.sleep(45)
    while True:
        try:
            await auto_block(s)
            await auto_quarantine(s)
            await sync_once(s)
        except (httpx.HTTPError, OSError) as exc:
            log.warning("block sync: %s", exc)
        except Exception:  # noqa: BLE001
            log.exception("block sync failed")
        await asyncio.sleep(60)
