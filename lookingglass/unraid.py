"""Unraid servers: hardware, array/disks, Docker containers (+ logs), VMs, UPS and notifications.

Uses the official Unraid API (GraphQL at ``<url>/graphql``, header ``x-api-key``), built into Unraid 7.2+
and available for older 6.12/7.x releases through the Unraid Connect plugin. Every section is fetched with
its own query so that fields missing on older API versions only disable that section.

Disks are never woken: see unraid_storage.py for which queries touch disks and when they are allowed.

Per-container CPU / memory comes from the API's ``dockerContainerStats`` subscription (API 4.29+): the API runs
``docker stats`` only while a client is subscribed, so each poll subscribes for a few seconds and leaves again.
Optionally a read-only Docker API endpoint (docker-socket-proxy) is used instead, and as a log fallback.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import math
import re
import ssl
import struct
import time
from collections import Counter
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable
from urllib.parse import urlsplit

import httpx
import websockets

from . import container_watch, crypto, db, nut
from . import unraid_storage as storage
from .config import Settings
from .detections import close_alerts, offline_for, raise_alert
from .ingest import EventWriter
from .parsers import parse_line
from .parsers.common import event
from .parsers.syslog import parse_iso

log = logging.getLogger(__name__)

# all of these come from emhttp's disks.ini - reading them never touches a disk (numReads/numWrites/color are
# not filled by the API, so they are not requested)
DISK_FIELDS = "id idx name device size status rotational temp numErrors fsSize fsFree fsUsed type warning critical fsType isSpinning transport comment"
DISK_FIELDS_BASIC = "id idx name device size status rotational temp numErrors fsSize fsFree fsUsed type warning critical fsType isSpinning"
DISK_FIELDS_OLD = "id idx name device size status rotational temp numErrors fsSize fsFree fsUsed type warning critical fsType"

QUERIES: dict[str, str] = {
    "info": """{ info {
        os { hostname distro release kernel arch uptime uefi }
        cpu { manufacturer brand cores threads speed speedmax socket packages { temp totalPower } }
        system { manufacturer model virtual }
        baseboard { manufacturer model memMax memSlots }
        versions { core { unraid api kernel } }
        memory { layout { size type clockSpeed manufacturer bank partNum serialNum formFactor } }
    } }""",
    # older API: fewer memory fields
    "info_basic": """{ info {
        os { hostname distro release kernel arch uptime uefi }
        cpu { manufacturer brand cores threads speed speedmax socket packages { temp totalPower } }
        system { manufacturer model virtual }
        baseboard { manufacturer model memMax memSlots }
        versions { core { unraid api kernel } }
        memory { layout { size type clockSpeed manufacturer } }
    } }""",
    "metrics": """{ metrics {
        cpu { percentTotal cpus { percentTotal } }
        memory { total used available percentTotal swapTotal swapUsed percentSwapTotal }
        network { name operstate rxSec txSec receiveErrors transmitErrors }
    } }""",
    # separate: on API <= 4.37.5 this runs smartctl on every disk (wakes them) - only sent when that is harmless
    "temps": """{ metrics { temperature { sensors { name type current { value status } warning critical } } } }""",
    # CPU package temperature + power (hwmon / RAPL - never touches a disk); read on every metrics poll
    "cpu_pkg": """{ info { cpu { packages { temp totalPower } } } }""",
    "metrics_basic": """{ metrics { cpu { percentTotal cpus { percentTotal } } memory { total used available percentTotal swapTotal swapUsed percentSwapTotal } } }""",
    "array": """{ array {
        state
        capacity { kilobytes { free used total } disks { free used total } }
        parityCheckStatus { status progress errors running paused speed date duration }
        parities { %s } disks { %s } caches { %s } boot { %s }
    } }""" % ((DISK_FIELDS,) * 4),
    "array_basic": """{ array {
        state
        capacity { kilobytes { free used total } disks { free used total } }
        parityCheckStatus { status progress errors running paused speed date duration }
        parities { %s } disks { %s } caches { %s } boot { %s }
    } }""" % ((DISK_FIELDS_BASIC,) * 4),
    # very old API without isSpinning: spin state unknown -> disk-touching queries are never sent
    "array_old": """{ array { state capacity { kilobytes { free used total } } parities { %s } disks { %s } caches { %s } } }"""
                 % ((DISK_FIELDS_OLD,) * 3),
    "docker": """{ docker { containers {
        id names image state status autoStart webUiUrl iconUrl created
        ports { ip privatePort publicPort type }
    } } }""",
    "docker_basic": """{ docker { containers { id names image state status autoStart created } } }""",
    "notifications": """{ notifications {
        overview { unread { info warning alert total } archive { total } }
        list(filter: { type: UNREAD, offset: 0, limit: 100 }) { id title subject description importance timestamp link }
    } }""",
    "vms": """{ vms { domains { id name state } } }""",
    "ups": """{ upsDevices { id name model status battery { chargeLevel estimatedRuntime health } power { loadPercentage currentPower inputVoltage outputVoltage } } }""",
    "shares": """{ shares { name free used size comment cache } }""",
    # Docker networks: their bridges (br-<id>, docker0, custom names) show up as network interfaces
    "docker_networks": """{ docker { networks { id name driver options } } }""",
    "docker_stats": "subscription { dockerContainerStats { id cpuPercent memUsage memPercent netIO blockIO } }",
    # wakes EVERY spun-down disk (smartctl -a without -n standby inside the API) - only sent when all disks spin
    "disks": """{ disks { id device name vendor size type interfaceType smartStatus temperature isSpinning serialNum firmwareRevision } }""",
}


class GraphQLError(Exception):
    pass


def _num(v: Any) -> float | None:
    try:
        f = float(v)
    except (TypeError, ValueError):
        return None
    return f if math.isfinite(f) else None


class UnraidClient:
    def __init__(self, server: dict[str, Any]) -> None:
        self.server = server
        self.http = httpx.AsyncClient(base_url=server["url"].rstrip("/"), verify=server["verify_ssl"],
                                      headers={"x-api-key": crypto.decrypt(server["api_key"]), "Content-Type": "application/json",
                                               "Accept": "application/json"},
                                      timeout=httpx.Timeout(30.0, connect=10.0), follow_redirects=True)
        self.ws_base = server["url"].rstrip("/")
        self.docker = None
        if server.get("docker_url"):
            self.docker = httpx.AsyncClient(base_url=server["docker_url"].rstrip("/"), timeout=httpx.Timeout(20.0, connect=5.0))

    async def query(self, q: str, variables: dict[str, Any] | None = None) -> dict[str, Any]:
        r = await self._post_graphql({"query": q, "variables": variables or {}})
        if r.status_code >= 400:
            raise GraphQLError(f"HTTP {r.status_code}: {r.text[:300]}")
        body = r.json()
        if body.get("errors") and not body.get("data"):
            raise GraphQLError("; ".join(e.get("message", "?") for e in body["errors"])[:500])
        return body.get("data") or {}

    async def _post_graphql(self, payload: dict[str, Any]) -> httpx.Response:
        """POST to /graphql, following redirects AS A POST. Unraid often redirects (http -> https, or to its
        *.myunraid.net name); httpx (like browsers) turns a POST into an empty GET on 301/302, which the API then
        rejects (CSRF block, or "must contain a non-empty `query`" with the developer sandbox on). The final
        address is remembered so later requests (and the websocket) go there directly."""
        url = "/graphql"
        for _ in range(5):
            r = await self.http.post(url, json=payload, follow_redirects=False)
            if r.status_code not in (301, 302, 303, 307, 308) or "location" not in r.headers:
                return r
            nxt = r.request.url.join(r.headers["location"])
            if nxt.path.rstrip("/") == "/graphql":  # same endpoint, new origin: use it from now on
                self.http.base_url = nxt.copy_with(path="", query=None, fragment=None)
                self.ws_base = str(self.http.base_url).rstrip("/")
                url = "/graphql"
            else:
                url = str(nxt)
        raise GraphQLError(f"too many redirects (last: {r.headers.get('location')})")

    async def subscribe(self, q: str, until: Callable[[list[dict[str, Any]]], bool], timeout: float) -> list[dict[str, Any]]:
        """Run a GraphQL subscription (graphql-ws protocol on /graphql) and return its results until ``until`` says
        enough or ``timeout`` seconds passed; then unsubscribe."""
        url = re.sub(r"^http", "ws", self.ws_base) + "/graphql"
        ctx = None
        if url.startswith("wss:"):
            ctx = ssl.create_default_context()
            if not self.server["verify_ssl"]:
                ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        out: list[dict[str, Any]] = []
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        async with websockets.connect(url, subprotocols=["graphql-transport-ws"], ssl=ctx, open_timeout=10,
                                      close_timeout=3, max_size=2 ** 22) as ws:
            await ws.send(json.dumps({"type": "connection_init",
                                      "payload": {"x-api-key": crypto.decrypt(self.server["api_key"])}}))
            ack = json.loads(await asyncio.wait_for(ws.recv(), 10))
            if ack.get("type") != "connection_ack":
                raise GraphQLError(f"subscription refused: {str(ack)[:200]}")
            await ws.send(json.dumps({"id": "1", "type": "subscribe", "payload": {"query": q}}))
            try:
                while not until(out):
                    left = deadline - loop.time()
                    if left <= 0:
                        break
                    try:
                        msg = json.loads(await asyncio.wait_for(ws.recv(), left))
                    except asyncio.TimeoutError:
                        break
                    kind = msg.get("type")
                    if kind == "ping":
                        await ws.send(json.dumps({"type": "pong"}))
                    elif kind == "next":
                        payload = msg.get("payload") or {}
                        if payload.get("errors") and not payload.get("data"):
                            raise GraphQLError("; ".join(e.get("message", "?") for e in payload["errors"])[:500])
                        out.append(payload.get("data") or {})
                    elif kind == "error":
                        raise GraphQLError("; ".join(e.get("message", "?") for e in msg.get("payload") or [])[:500])
                    elif kind == "complete":
                        break
            finally:
                try:
                    await ws.send(json.dumps({"id": "1", "type": "complete"}))
                except websockets.ConnectionClosed:
                    pass
        return out

    async def close(self) -> None:
        await self.http.aclose()
        if self.docker:
            await self.docker.aclose()


class UnraidServerPoller:
    def __init__(self, server: dict[str, Any], settings: Settings, writer: EventWriter) -> None:
        self.server = server
        self.sid = server["id"]
        self.name = server["name"]
        self.settings = settings
        self.writer = writer
        self.client = UnraidClient(server)
        self.status: dict[str, Any] = {"ok": None, "error": None, "last": None, "sections": {}}
        self.failures = 0
        self.seen_notifications: set[str] = set()
        self.log_cursors: dict[str, str] = {}
        self.syslog_line = 0  # number of the last /var/log/syslog line read (0 = none yet)
        self.syslog_anchor: str | None = None  # that line's text: still there = same file, else it was rotated
        self.syslog_started = False  # read once since the start (a later empty file is read from line 1)
        self.threads = 0  # CPU threads of the server: container CPU % is shown as a share of all of them
        self.last_run: dict[str, float] = {}
        self.awake_history: list[bool] = []  # "every sleep-capable disk spins" for the last array readings
        self.api_version: str | None = None
        self.smart_done: dict[str, float] = {}
        self._nets: dict[str, str] = {}  # Docker network names by bridge interface (br-<id>, docker0, …)
        self.boot_at: float | None = None  # when the server booted (Unraid API: os.uptime)
        self.reachable_since: float | None = None  # first good poll since Looking Glass started / the server came back
        self.ctr_state: dict[str, tuple[str, float]] = {}  # container -> (state, seen in that state since)
        self.unhealthy_since: dict[str, float] = {}  # container -> first poll its health check failed
        self.restarts = container_watch.RestartTracker()  # start / crash times per container (restart loops)
        self.unreachable_since: float | None = None  # first failed poll of the current outage
        self.unreachable_alerted = False
        self.open_checked = False  # an 'unreachable' alert left open from before a restart is closed on the first good poll

    @property
    def prefs(self) -> dict[str, Any]:
        return storage.clean_prefs(self.server.get("storage"))

    def disks_awake(self) -> bool:
        """Safe to run a disk-touching query: all disks were spinning in the last two array readings."""
        return len(self.awake_history) >= 2 and all(self.awake_history[-2:])

    def due(self, key: str, interval: int) -> bool:
        if time.time() - self.last_run.get(key, 0) >= interval:
            self.last_run[key] = time.time()
            return True
        return False

    async def snap(self, key: str, data: Any) -> None:
        await db.set_snapshot(f"unraid:{self.sid}:{key}", data)

    async def section(self, key: str, *query_names: str) -> dict[str, Any] | None:
        """Run the first query variant that works (newer schema first, basic fallback after)."""
        err = None
        for qn in query_names:
            try:
                data = await self.client.query(QUERIES[qn])
                self.status["sections"][key] = {"ok": True, "variant": qn}
                return data
            except GraphQLError as exc:
                err = str(exc)
        self.status["sections"][key] = {"ok": False, "error": err}
        return None

    async def step(self, name: str, fn: Callable[[], Awaitable[None]]) -> None:
        """Run one part of a poll. An unexpected error (bad data, a bug) only stops that part and is shown on the
        page (Unraid › Overview › Connection) and in the container log; connection errors stop the whole poll."""
        try:
            await fn()
        except (httpx.HTTPError, OSError, GraphQLError):
            raise
        except Exception as exc:  # noqa: BLE001
            log.exception("unraid %s: %s failed", self.name, name)
            self.status["sections"][name] = {"ok": False, "error": f"{type(exc).__name__}: {exc}"[:300]}

    async def poll(self) -> None:
        p = max(20, self.settings.poll_interval)
        if self.failures or self.reachable_since is None:  # (back) online: maybe rebooted - read the boot time now
            self.reachable_since = time.time()
            self.last_run.pop("info", None)
        try:
            if self.due("info", 600):
                await self.step("info", self.poll_info)
            if self.due("metrics", p):
                await self.step("metrics", self.poll_metrics)
            if self.due("array", min(p, 60)):
                await self.step("array", self.poll_array)
            await self.step("temps", self.poll_temps)
            await self.step("smart", self.poll_smart)
            if self.due("docker", p):
                await self.step("docker", self.poll_docker)
            if self.due("notifications", 120):
                await self.step("notifications", self.poll_notifications)
            if self.due("misc", 300):
                await self.step("misc", self.poll_misc)
            if self.server.get("collect_logs") and self.due("logs", 120):
                await self.step("container_logs", self.poll_container_logs)
                await self.step("container_log_rules", self.check_logs)
                await self.step("syslog", self.poll_syslog)
            if self.due("docker_stats", max(p, 60)):
                await self.step("docker_stats", self.poll_stats)
            self.failures = 0
            self.status.update(ok=True, error=None, last=time.time())
            await self.reachable()
        except (httpx.HTTPError, OSError, GraphQLError) as exc:
            self.failures += 1
            self.status.update(ok=False, error=f"{type(exc).__name__}: {exc}", last=time.time())
            log.warning("unraid %s: %s", self.name, exc)
            await self.unreachable(f"{type(exc).__name__}: {exc}")

    async def unreachable(self, error: str, now: float | None = None) -> None:
        """A failed poll: 'server unreachable' once it has failed for the grace time (Settings › Data & detection)
        and at least 3 polls in a row - a reboot of the server or of OPNsense in between stays quiet."""
        now = now or time.time()
        if self.unreachable_since is None:
            self.unreachable_since = now
        grace = max(0, self.settings.unraid_offline_grace) * 60
        if not self.unreachable_alerted and self.failures >= 3 and now - self.unreachable_since >= grace:
            self.unreachable_alerted = True
            await raise_alert("unraid_unreachable", "medium", f"Unraid server {self.name} is unreachable",
                              f"unraid_down:{self.sid}",
                              description=f"No answer for {offline_for(now - self.unreachable_since)}: {error}")

    async def reachable(self, now: float | None = None) -> None:
        """A good poll: an open 'unreachable' alert closes by itself."""
        if self.unreachable_since is None and self.open_checked:
            return
        why = "the server answers again" + (f" (it was unreachable for "
                                            f"{offline_for((now or time.time()) - self.unreachable_since)})"
                                            if self.unreachable_since is not None else "")
        self.unreachable_since, self.unreachable_alerted, self.open_checked = None, False, True
        await close_alerts("unraid_unreachable", [f"unraid_down:{self.sid}"], why)

    # ------------------------------------------------------------ sections ---
    async def poll_info(self) -> None:
        d = await self.section("info", "info", "info_basic")
        if d:
            await self.snap("info", d.get("info"))
            up = ((d.get("info") or {}).get("os") or {}).get("uptime")
            boot = parse_iso(up) if isinstance(up, str) else None
            self.boot_at = boot.timestamp() if boot and boot.timestamp() <= time.time() + 300 else None
            self.api_version = (((d.get("info") or {}).get("versions") or {}).get("core") or {}).get("api")
            threads = _num(((d.get("info") or {}).get("cpu") or {}).get("threads"))
            if threads and not self.threads:
                self.threads = int(threads)

    async def poll_misc(self) -> None:
        for key in ("vms", "shares"):
            d = await self.section(key, key)
            if d is not None:
                await self.snap(key, d.get(key))
        # the API's UPS query fails when Unraid's own UPS service (apcupsd) is not set up - NUT is asked anyway
        d = await self.section("ups", "ups")
        api_ups = (d or {}).get("upsDevices") or []
        found = api_ups + await self.nut_ups(bool(api_ups))
        if d is None and found:  # covered by NUT: the API error is expected, not a problem
            self.status["sections"]["ups"] = {"ok": True, "variant": "NUT only"}
        if d is not None or found:
            await self.snap("ups", found)
        await self.check_ups()

    async def nut_ups(self, api_has_ups: bool) -> list[dict[str, Any]]:
        """UPS from a NUT server (Unraid NUT plugin). Setting empty: try the Unraid host itself, but only when the
        API reports no UPS and without complaining if nothing answers; 'off': never; otherwise that server."""
        setting = str(self.server.get("nut") or "").strip()
        if setting.lower() == "off" or (not setting and api_has_ups):
            self.status["sections"].pop("nut", None)
            return []
        ups, host, port = nut.parse_target(setting, urlsplit(self.server["url"]).hostname)
        try:
            found = await nut.read_ups(host, port, ups)
        except (OSError, ConnectionError, asyncio.TimeoutError) as exc:
            if setting:
                self.status["sections"]["nut"] = {"ok": False, "error": f"NUT {host}:{port}: {type(exc).__name__} {exc}"[:300]}
            else:
                self.status["sections"].pop("nut", None)
            return []
        self.status["sections"]["nut"] = {"ok": True, "variant": f"{host}:{port}"}
        return found

    async def docker_networks(self) -> dict[str, str]:
        """{bridge interface: Docker network name}, every 10 minutes: from the Unraid API, else the Docker API
        (socket proxy needs NETWORKS=1). Without either the names stay technical - not an error."""
        if self.due("docker_networks", 600):
            nets: list[dict[str, Any]] | None = None
            d = await self.section("docker_networks", "docker_networks")
            if d is not None:
                nets = [{"id": _short_id(n.get("id")), "name": n.get("name"), "driver": n.get("driver"), "options": n.get("options")}
                        for n in (d.get("docker") or {}).get("networks") or []]
            elif self.client.docker:
                try:
                    r = await self.client.docker.get("/networks")
                    r.raise_for_status()
                    nets = [{"id": n.get("Id"), "name": n.get("Name"), "driver": n.get("Driver"), "options": n.get("Options")}
                            for n in r.json()]
                    self.status["sections"]["docker_networks"] = {"ok": True, "variant": "Docker API"}
                except (httpx.HTTPError, ValueError):
                    pass
            if nets is None:
                self.status["sections"].pop("docker_networks", None)
            else:
                self._nets = interface_names(nets)
        return self._nets

    async def poll_stats(self) -> None:
        """CPU / memory per container: Docker API (socket proxy) when configured, else - or when that fails - the
        Unraid API subscription."""
        if self.client.docker:
            try:
                await self.poll_docker_stats()
                return
            except (httpx.HTTPError, OSError, ValueError) as exc:
                hint = " - the socket proxy needs CONTAINERS=1" if "403" in str(exc) else ""
                self.status["sections"]["docker_api"] = {"ok": False, "error": f"Docker API: {type(exc).__name__}: {exc}{hint}"[:300]}
        await self.poll_docker_stats_api()

    async def poll_metrics(self) -> None:
        d = await self.section("metrics", "metrics", "metrics_basic")
        if not d:
            return
        m = d.get("metrics") or {}
        await self.snap("metrics", m)
        sid = str(self.sid)
        rows: list[tuple[str, str, float]] = []
        cpu, mem = m.get("cpu") or {}, m.get("memory") or {}
        if _num(cpu.get("percentTotal")) is not None:
            rows.append(("unraid_cpu_pct", sid, round(_num(cpu["percentTotal"]), 2)))
        if cpu.get("cpus"):
            self.threads = len(cpu["cpus"])  # one entry per thread
        for i, c in enumerate(cpu.get("cpus") or []):
            if _num(c.get("percentTotal")) is not None:
                rows.append(("unraid_core_pct", f"{sid}:{i}", round(_num(c["percentTotal"]), 2)))
        if _num(mem.get("percentTotal")) is not None:
            rows.append(("unraid_mem_pct", sid, round(_num(mem["percentTotal"]), 2)))
        if _num(mem.get("percentSwapTotal")) is not None:
            rows.append(("unraid_swap_pct", sid, round(_num(mem["percentSwapTotal"]), 2)))
        nets = await self.docker_networks() if m.get("network") else {}
        traffic: dict[str, list[float]] = {}
        for n in m.get("network") or []:
            label = net_label(n.get("name") or "", nets)
            if label and _num(n.get("rxSec")) is not None:
                t = traffic.setdefault(label, [0.0, 0.0])
                t[0] += _num(n["rxSec"]) * 8
                t[1] += (_num(n.get("txSec")) or 0.0) * 8
        for label, (rx, tx) in traffic.items():
            rows.append(("unraid_net_rx_bps", f"{sid}:{label}", round(rx, 1)))
            rows.append(("unraid_net_tx_bps", f"{sid}:{label}", round(tx, 1)))
        self.status["sections"]["network"] = (
            {"ok": True} if m.get("network") else
            {"ok": False, "error": "this Unraid API version reports no network metrics"
                                   if self.status["sections"].get("metrics", {}).get("variant") == "metrics_basic"
                                   else "no network interfaces reported"})
        # CPU package temperature + power, every poll: the sensor list (poll_temps) does not contain the package
        # temperature, and it may be skipped anyway (spun-down disks on older APIs). Reading it never touches a disk.
        # An API without it is asked again every 6 hours (it may have been updated meanwhile).
        if time.time() - self.last_run.get("cpu_pkg_unsupported", 0) > 6 * 3600:
            d = await self.section("cpu_pkg", "cpu_pkg")
            if d is None:  # older API without it: not an error, just not available
                self.status["sections"].pop("cpu_pkg", None)
                self.last_run["cpu_pkg_unsupported"] = time.time()
            pkgs = (((d or {}).get("info") or {}).get("cpu") or {}).get("packages") or {}
            for i, t in enumerate(pkgs.get("temp") or []):
                if _num(t) is not None and _num(t) > 0:
                    rows.append(("unraid_temp", f"{sid}:CPU package{f' {i}' if i else ''}", _num(t)))
            if _num(pkgs.get("totalPower")) is not None:
                rows.append(("unraid_cpu_power_w", sid, _num(pkgs["totalPower"])))
        await db.add_metrics(rows)

    async def poll_temps(self) -> None:
        """Temperature sensors. API > 4.37.5: harmless, every poll. Older: only while every disk spins anyway."""
        mode = self.prefs["sensor_temps"]
        safe = storage.temps_never_wake(self.api_version)
        self.status["disk_policy"] = {"sensor_temps": mode, "api": self.api_version, "temps_never_wake": safe,
                                      "all_disks_spinning": self.disks_awake()}
        if mode == "off" or not (safe or self.disks_awake()):
            return
        if not self.due("temps", max(20, self.settings.poll_interval) if safe else 600):
            return
        d = await self.section("temps", "temps")
        if not d:
            return
        sensors = ((d.get("metrics") or {}).get("temperature") or {}).get("sensors") or []
        await self.snap("temps", {"sensors": sensors})
        sid, rows = str(self.sid), []
        for s in sensors:
            v = _num((s.get("current") or {}).get("value"))
            if v is None:
                continue
            rows.append(("unraid_temp", f"{sid}:{s.get('name')}", v))
            crit = _num(s.get("critical"))
            if crit and v >= crit:
                await raise_alert("unraid_temp", "high", f"{self.name}: sensor {s.get('name')} at {v:.0f}°C",
                                  f"unraid_temp:{self.sid}:{s.get('name')}", description="Temperature above critical threshold.")
        await db.add_metrics(rows)

    async def poll_smart(self) -> None:
        """Physical disk SMART data, per array/pool on its own interval and only while every disk already spins."""
        prefs = self.prefs
        now = time.time()
        storage_snap = await db.get_snapshot(f"unraid:{self.sid}:storage") or {}
        due = [g["name"] for g in storage_snap.get("groups") or [] if not g.get("excluded") and g.get("smart_minutes")
               and now - self.smart_done.get(g["name"], 0) >= g["smart_minutes"] * 60]
        if not due or not self.disks_awake():
            return
        d = await self.section("disks", "disks")
        if d is None:
            return
        dev_group = {}
        for g in storage_snap.get("groups") or []:
            for m in g.get("members") or []:
                if m.get("device"):
                    dev_group[str(m["device"]).rsplit("/", 1)[-1]] = g["name"]
        old = {x.get("device"): x for x in ((await db.get_snapshot(f"unraid:{self.sid}:disks")) or []) if isinstance(x, dict)}
        for disk in d.get("disks") or []:
            dev = str(disk.get("device") or "").rsplit("/", 1)[-1]
            grp = dev_group.get(dev)
            if grp is None or storage.group_prefs(prefs, grp)["exclude"] or grp not in due:
                continue
            old[disk.get("device")] = {**disk, "group": grp, "checked": now}
            if disk.get("smartStatus") not in (None, "OK"):
                await raise_alert("unraid_smart", "high", f"{self.name}: SMART status of {disk.get('name')} ({dev}) is {disk.get('smartStatus')}",
                                  f"unraid_smart:{self.sid}:{dev}", description="Check the disk's SMART report in the Unraid web UI.")
        for name in due:
            self.smart_done[name] = now
        await self.snap("disks", [v for v in old.values() if not storage.group_prefs(prefs, v.get("group") or "")["exclude"]])

    async def poll_array(self) -> None:
        """Array + pools from emhttp state (never touches a disk)."""
        d = await self.section("array", "array", "array_basic", "array_old")
        if not d:
            return
        arr = d.get("array") or {}
        self.awake_history = (self.awake_history + [storage.all_awake(arr)])[-3:]
        prefs = self.prefs
        groups = storage.build_groups(arr, prefs)
        excluded = {g["name"] for g in groups if g["excluded"]}
        await self.snap("storage", {"state": arr.get("state"), "parityCheckStatus": arr.get("parityCheckStatus"),
                                    "boot": arr.get("boot"), "groups": groups, "all_awake": self.disks_awake()})
        # filtered raw view for the AI analyst
        await self.snap("array", {**arr, "parities": arr.get("parities") if "array" not in excluded else [],
                                  "disks": arr.get("disks") if "array" not in excluded else [],
                                  "caches": [c for g in groups if g["kind"] == "pool" and not g["excluded"] for c in g["members"]]})
        sid = str(self.sid)
        rows: list[tuple[str, str, float]] = []
        if arr.get("state") and arr["state"] != "STARTED":
            await raise_alert("unraid_array", "high", f"{self.name}: array state {arr['state']}", f"unraid_array:{self.sid}",
                              description="The Unraid array is not started.")
        pc = arr.get("parityCheckStatus") or {}
        if "array" not in excluded and (pc.get("errors") or 0) > 0:
            await raise_alert("unraid_parity", "medium", f"{self.name}: parity check found {pc['errors']} errors",
                              f"unraid_parity:{self.sid}", description=str(pc))
        for g in groups:
            if g["excluded"]:
                continue
            gl = f"{sid}:{g['name']}"
            if g.get("used_pct") is not None:
                rows.append(("unraid_pool_used_pct", gl, g["used_pct"]))
                if g["name"] == "array":
                    rows.append(("unraid_array_used_pct", sid, g["used_pct"]))
            if g["disks"] - g["ssd"]:
                rows.append(("unraid_group_spinning", gl, float(g["spinning"])))
            for disk in g["members"]:
                name = disk.get("name") or disk.get("device") or "?"
                temp = _num(disk.get("temp"))
                if temp is not None:
                    rows.append(("unraid_disk_temp", f"{sid}:{name}", temp))
                    crit, warn = _num(disk.get("critical")) or 55, _num(disk.get("warning")) or 50
                    if temp >= crit or temp >= warn:
                        await raise_alert("unraid_disk_temp", "high" if temp >= crit else "medium",
                                          f"{self.name}: disk {name} at {temp:.0f}°C", f"unraid_dtemp:{self.sid}:{name}",
                                          description=f"Disk temperature above {'critical' if temp >= crit else 'warning'} threshold.")
                if disk.get("used_pct") is not None:
                    rows.append(("unraid_disk_used_pct", f"{sid}:{name}", disk["used_pct"]))
                status = disk.get("status")
                if status and status not in ("DISK_OK", "DISK_NP"):
                    await raise_alert("unraid_disk", "high", f"{self.name}: disk {name} status {status}",
                                      f"unraid_disk:{self.sid}:{name}", description=str(disk))
                if (_num(disk.get("numErrors")) or 0) > 0:
                    await raise_alert("unraid_disk_errors", "medium", f"{self.name}: disk {name} has {disk['numErrors']} I/O errors",
                                      f"unraid_derr:{self.sid}:{name}", description="Check SMART data and cables.")
        await db.add_metrics(rows)

    async def poll_docker(self) -> None:
        d = await self.section("docker", "docker", "docker_basic")
        if not d:
            return
        containers = (d.get("docker") or {}).get("containers") or []
        await self.snap("docker", containers)
        running = sum(1 for c in containers if c.get("state") == "RUNNING")
        await db.add_metrics([("unraid_containers_running", str(self.sid), running),
                              ("unraid_containers_total", str(self.sid), len(containers))])
        await self.check_containers(containers)
        await self.check_restarts(containers)
        await self.check_health(containers)

    async def check_containers(self, containers: list[dict[str, Any]], now: float | None = None) -> None:
        """'Container stopped' alerts, not while the server is still starting up (after a reboot Unraid starts the
        containers one after another): only once the server has been up and the container stopped for the grace time.
        An open alert closes by itself once its container has been running again for that long."""
        now = now or time.time()
        grace = max(1, self.settings.unraid_container_grace) * 60
        up_since = max(self.boot_at or 0, self.reachable_since or now)
        prefix = f"unraid_ctr:{self.sid}:"
        open_fps = {r["fingerprint"] for r in await db.pool().fetch(
            "SELECT fingerprint FROM alerts WHERE rule = 'unraid_container_down' AND status <> 'closed' "
            "AND fingerprint LIKE $1", prefix.replace("%", r"\%").replace("_", r"\_") + "%")}
        # stopped / paused on purpose from Looking Glass (container_actions.py): no "is stopped" alert until it runs again
        from . import container_actions
        held = await container_actions.held(self.sid)
        await container_actions.release(self.sid, [(c.get("names") or ["?"])[0].lstrip("/") for c in containers
                                                   if str(c.get("state") or "") == "RUNNING"])
        for c in containers:
            name = (c.get("names") or ["?"])[0].lstrip("/")
            state = str(c.get("state") or "")
            if (prev := self.ctr_state.get(name)) is None or prev[0] != state:
                self.ctr_state[name] = prev = (state, now)
            since, fp = prev[1], prefix + name
            if c.get("autoStart") and state == "EXITED" and name in held:
                continue
            if c.get("autoStart") and state == "EXITED" and now - up_since >= grace and now - since >= grace:
                await raise_alert("unraid_container_down", "medium", f"{self.name}: container {name} is stopped", fp,
                                  description=f"Container is set to autostart but its state is EXITED ({c.get('status')}).")
            elif state == "RUNNING" and fp in open_fps and now - since >= grace:
                await db.pool().execute(
                    "UPDATE alerts SET status = 'closed', close_reason = 'resolved', data = coalesce(data, '{}') || $2::jsonb, "
                    "description = coalesce(description, '') || $3 WHERE fingerprint = $1 AND status <> 'closed'", fp,
                    {"auto_closed": True}, f"\n\nClosed automatically: the container is running again "
                                           f"({c.get('status') or 'RUNNING'}).")
                log.info("unraid %s: container %s running again - alert closed", self.name, name)

    async def check_restarts(self, containers: list[dict[str, Any]], now: float | None = None) -> None:
        """'Container keeps restarting': N starts / crashes within M minutes (Settings › Data & detection). A few
        restarts (an update, a manual restart, the server booting) stay quiet. Closes by itself once it stays up."""
        now = now or time.time()
        n_max, window = self.settings.unraid_restart_count, max(1, self.settings.unraid_restart_minutes) * 60
        names = []
        for c in containers:
            name = (c.get("names") or ["?"])[0].lstrip("/")
            names.append(name)
            self.restarts.observe(name, str(c.get("status") or ""), now)
        self.restarts.forget(now - max(window, 3600) * 2)
        counts = {n: self.restarts.count(n, now - 3600) for n in names}
        await self.snap("restarts", {n: {"last_hour": k, "last": self.restarts.last(n)} for n, k in counts.items()})
        prefix = f"unraid_restart:{self.sid}:"
        open_fps = {r["fingerprint"] for r in await db.pool().fetch(
            "SELECT fingerprint FROM alerts WHERE rule = 'unraid_container_restarting' AND status <> 'closed' "
            "AND fingerprint LIKE $1", prefix.replace("%", r"\%").replace("_", r"\_") + "%")}
        calm = []
        for c in containers:
            name = (c.get("names") or ["?"])[0].lstrip("/")
            n = self.restarts.count(name, now - window)
            if n_max and n >= n_max:
                mins = window // 60
                await raise_alert(
                    "unraid_container_restarting", "high" if n >= 3 * n_max else "medium",
                    f"{self.name}: container {name} keeps restarting ({n}× in {mins} min)", prefix + name, count=n,
                    mode="max", events={"source": "docker", "host": self.name, "program": name},
                    data={"server_id": self.sid, "container": name, "restarts": n, "minutes": mins},
                    description=f"The container started or crashed {n} times in the last {mins} minutes (now: "
                                f"{c.get('status') or c.get('state')}). Something inside it fails right after it "
                                "starts - its log (Unraid › Docker › logs, or the events linked here) usually says what. "
                                "Limit: Settings › Data & detection › Unraid: container keeps restarting.")
            elif prefix + name in open_fps and self.restarts.count(name, now - 2 * window) == 0:
                calm.append(prefix + name)
        if calm:
            await close_alerts("unraid_container_restarting", calm,
                               f"no restarts for {2 * window // 60} minutes")

    async def check_health(self, containers: list[dict[str, Any]], now: float | None = None) -> None:
        """'Container unhealthy': its own Docker health check (HEALTHCHECK in the image or --health-cmd) has failed for
        the set minutes (Settings › Data & detection). Closes by itself once the check passes again."""
        now = now or time.time()
        wait = self.settings.unraid_unhealthy_minutes
        prefix = f"unraid_health:{self.sid}:"
        open_fps = {r["fingerprint"] for r in await db.pool().fetch(
            "SELECT fingerprint FROM alerts WHERE rule = 'unraid_container_unhealthy' AND status <> 'closed' "
            "AND fingerprint LIKE $1", prefix.replace("%", r"\%").replace("_", r"\_") + "%")}
        fine: dict[str, str] = {}
        for c in containers:
            name = (c.get("names") or ["?"])[0].lstrip("/")
            status = str(c.get("status") or "")
            if container_watch.health(status) != "unhealthy":
                self.unhealthy_since.pop(name, None)
                fine[prefix + name] = status or str(c.get("state") or "")
                continue
            since = self.unhealthy_since.setdefault(name, now)
            if wait and now - since >= wait * 60:
                mins = max(1, int((now - since) // 60))
                await raise_alert(
                    "unraid_container_unhealthy", "medium", f"{self.name}: container {name} is unhealthy", prefix + name,
                    events={"source": "docker", "host": self.name, "program": name},
                    data={"server_id": self.sid, "container": name},
                    description=f"The container's own health check has failed for {mins} minute{'s' if mins != 1 else ''} "
                                f"({status}). It runs, but does not work as it should: its log (Unraid › Docker › logs, "
                                "or the events linked here) usually says why. In Unraid: Docker tab › the container › "
                                "Restart is often enough. Wait time: Settings › Data & detection › Unraid: unhealthy "
                                "alerts wait.")
        if done := [fp for fp in open_fps if fp in fine]:
            for fp in done:
                await close_alerts("unraid_container_unhealthy", [fp],
                                   f"the container is no longer unhealthy ({fine[fp]})")

    async def check_logs(self) -> None:
        """Log alert rules (Unraid › Docker): too many matching lines of a container within the rule's minutes."""
        containers = await db.get_snapshot(f"unraid:{self.sid}:docker") or []
        names = [(c.get("names") or ["?"])[0].lstrip("/") for c in containers if isinstance(c, dict)]
        if not names:
            return
        rules = await container_watch.load_rules()
        default = container_watch.default_rule(self.settings)
        critical = container_watch.critical_rule(self.settings)
        groups: dict[int | str, tuple[container_watch.LogRule, list[str]]] = {}
        for name in names:
            for r in container_watch.rules_for(name, self.sid, rules, default, critical):
                if r.threshold > 0:
                    groups.setdefault(r.id if r.id is not None else r.key, (r, []))[1].append(name)
        # the critical rule first: a container it alerts for gets no second "error lines" alert from the default rule
        order = sorted(groups.items(), key=lambda kv: kv[0] != "critical")
        critical_hit: set[str] = set()
        prefix = f"unraid_logerr:{self.sid}:"
        open_fps = {r["fingerprint"] for r in await db.pool().fetch(
            "SELECT fingerprint FROM alerts WHERE rule = 'unraid_container_errors' AND status <> 'closed' "
            "AND fingerprint LIKE $1", prefix.replace("%", r"\%").replace("_", r"\_") + "%")}
        hit: set[str] = set()
        for rid, (rule, ctrs) in order:
            for row in await container_watch.count_matches(self.name, ctrs, rule, rule.minutes):
                fp = f"{prefix}{row['program']}:{rid}"
                if row["n"] < rule.threshold:
                    continue
                if rid == "critical":
                    critical_hit.add(row["program"])
                elif rid == "default" and row["program"] in critical_hit:
                    if fp in open_fps:
                        hit.add(fp)  # keep an open one open; it closes by itself later
                    continue
                hit.add(fp)
                what = "emergency / critical lines" if rid == "critical" else "error lines" if not rule.match else "matching lines"
                examples = "\n".join(f"  {e}" for e in row["examples"] or [])
                await raise_alert(
                    "unraid_container_errors", rule.severity,
                    f"{self.name}: {row['n']} {what} in the log of {row['program']} ({rule.minutes} min)", fp,
                    count=row["n"], mode="max",
                    events={"source": "docker", "host": self.name, "program": row["program"],
                            **({"min_severity": rule.max_level} if not rule.match else {})},
                    data={"server_id": self.sid, "container": row["program"], "log_rule": rule.name, "lines": row["n"]},
                    description=f"{row['n']} {what} in {rule.minutes} minutes (alert from {rule.threshold}, rule "
                                f"“{rule.name}”). Newest:\n{examples}\n\nAdjust what counts for this container - "
                                "other words, exceptions, a higher limit or 0 = no log alerts - under Unraid › Docker › "
                                "Log alert rules.")
        # an open alert closes once 3 windows of its rule together have fewer lines than the limit (or the rule is gone)
        done = []
        for fp in open_fps - hit:
            ctr, _, rid = fp[len(prefix):].rpartition(":")
            rule = {"default": default, "critical": critical}.get(rid) or next((r for r in rules if str(r.id) == rid), None)
            rows = await container_watch.count_matches(self.name, [ctr], rule, 3 * rule.minutes) \
                if rule and rule.threshold > 0 else []
            if not rows or rows[0]["n"] < rule.threshold:
                done.append(fp)
        if done:
            await close_alerts("unraid_container_errors", done, "the container log is below its limit again")

    async def poll_notifications(self) -> None:
        d = await self.section("notifications", "notifications")
        if not d:
            return
        n = d.get("notifications") or {}
        items = n.get("list") or []
        await self.snap("notifications", {"overview": n.get("overview"), "list": items})
        for it in items:
            nid = str(it.get("id"))
            if nid in self.seen_notifications:
                continue
            self.seen_notifications.add(nid)
            importance = str(it.get("importance") or "INFO").upper()
            ts = _parse_ts(it.get("timestamp"))
            self.writer.put(event(ts, "unraid", host=self.name, program="notification",
                                  severity={"ALERT": 2, "WARNING": 4}.get(importance, 6), action="notification",
                                  message=f"[{importance}] {it.get('title', '')}: {it.get('subject', '')} - {it.get('description', '')}"[:4000],
                                  data={"server_id": self.sid, "importance": importance, "title": it.get("title"),
                                        "subject": it.get("subject"), "link": it.get("link")},
                                  uid=f"unraid-notif:{self.sid}:{nid}"))
            if importance in ("ALERT", "WARNING"):
                await raise_alert("unraid_notification", "high" if importance == "ALERT" else "medium",
                                  f"{self.name}: {it.get('subject') or it.get('title')}",
                                  f"unraid_notif:{self.sid}:{it.get('title')}:{it.get('subject')}",
                                  description=str(it.get("description") or ""))

    async def check_ups(self) -> None:
        ups = await db.get_snapshot(f"unraid:{self.sid}:ups") or []
        for u in ups if isinstance(ups, list) else []:
            status = str(u.get("status") or "")
            if status and "online" not in status.lower():
                await raise_alert("unraid_ups", "high", f"{self.name}: UPS {u.get('name')} {status}",
                                  f"unraid_ups:{self.sid}:{u.get('name')}", description=str(u))
            charge = (u.get("battery") or {}).get("chargeLevel")
            if charge is not None:
                await db.add_metrics([("unraid_ups_charge", f"{self.sid}:{u.get('name')}", charge),
                                      ("unraid_ups_load", f"{self.sid}:{u.get('name')}", (u.get("power") or {}).get("loadPercentage") or 0)])

    # ---------------------------------------------------------------- logs ---
    # The Unraid API (docker { logs }) runs `docker logs` and returns only its stdout: every line a container writes
    # to stderr is missing there - nginx's [emerg] / [error], most Python / Go / Node errors. A Docker API (socket
    # proxy) returns both streams, so it is used first when one is set up; the Unraid API is the fallback.
    API_LOG_TAIL = 2000  # the Unraid API's maximum

    async def poll_container_logs(self) -> None:
        containers = await db.get_snapshot(f"unraid:{self.sid}:docker") or []
        sem = asyncio.Semaphore(4)
        used: set[str] = set()
        gaps: list[str] = []

        async def one(c: dict[str, Any]) -> None:
            if c.get("state") != "RUNNING":
                return
            name = (c.get("names") or ["?"])[0].lstrip("/")
            since = self.log_cursors.get(c["id"])
            lines: list[tuple[Any, str, str | None]] | None = None
            async with sem:
                if self.client.docker:
                    lines = await self.docker_logs(c, since)
                    if lines is not None:
                        used.add("docker")
                if lines is None:
                    try:
                        q = ("query($id: PrefixedID!, $since: DateTime, $tail: Int) { docker { logs(id: $id, since: $since, tail: $tail) "
                             "{ cursor lines { timestamp message } } } }")
                        tail = 200 if since is None else self.API_LOG_TAIL
                        d = await self.client.query(q, {"id": c["id"], "since": since, "tail": tail})
                        logs = (d.get("docker") or {}).get("logs") or {}
                        lines = [(ln.get("timestamp"), ln.get("message", ""), None) for ln in logs.get("lines") or []]
                        if logs.get("cursor"):
                            self.log_cursors[c["id"]] = logs["cursor"]
                        used.add("api")
                        if since is not None and len(lines) >= tail:
                            gaps.append(name)  # more new lines than one answer holds: the older ones are lost
                    except GraphQLError:
                        return
            self.put_container_lines(name, lines)

        await asyncio.gather(*(one(c) for c in containers if isinstance(c, dict)))
        if gaps:
            log.warning("unraid %s: more than %d new log lines since the last poll for %s - older lines skipped",
                        self.name, self.API_LOG_TAIL, ", ".join(sorted(gaps)))
        if "api" in used:
            why = ("Docker API not reachable for logs - " if self.client.docker else "")
            self.status["sections"]["container_logs"] = {
                "ok": True, "variant": "Unraid API (stdout only)",
                "warning": why + "container logs come from the Unraid API, which only returns what containers write to "
                         "stdout: errors written to stderr (nginx [emerg] / [error], most crash messages) are missing. "
                         "Add a Docker API (docker-socket-proxy with CONTAINERS=1) under Settings › Unraid servers to "
                         "get both." + (f" Lines skipped (over {self.API_LOG_TAIL} per poll): {', '.join(sorted(gaps))}."
                                        if gaps else "")}
        elif "docker" in used:
            self.status["sections"]["container_logs"] = {"ok": True, "variant": "Docker API (stdout + stderr)"}

    def put_container_lines(self, container: str, lines: list[tuple[Any, str, str | None]]) -> None:
        """Store log lines. The same text at the same time can really happen more than once (a crash loop printing the
        same error, a timestamp with only millisecond precision): the n-th copy within one answer gets its own key, so
        it is stored once per occurrence - and a line fetched again by the next poll still counts once."""
        seen: Counter[tuple[str, str]] = Counter()
        for ts_s, msg, stream in lines:
            key = (str(ts_s), msg or "")
            n = seen[key]
            seen[key] += 1
            self.put_container_line(container, ts_s, msg, stream, n)

    def put_container_line(self, container: str, ts_s: Any, msg: str, stream: str | None = None, n: int = 0) -> None:
        msg = (msg or "").rstrip()
        if not msg:
            return
        sev = container_watch.line_severity(msg)
        ts = _parse_ts(ts_s)
        uid = hashlib.sha1(f"{self.sid}|{container}|{ts_s}|{msg}{f'|{n}' if n else ''}".encode()).hexdigest()
        data: dict[str, Any] = {"server_id": self.sid, "container": container}
        if stream:
            data["stream"] = stream
        self.writer.put(event(ts, "docker", host=self.name, program=container, severity=sev,
                              action="container_log", message=msg[:4000], data=data, uid=f"ctr:{uid}"))

    async def docker_logs(self, c: dict[str, Any], since: str | None) -> list[tuple[str, str, str]] | None:
        """Logs through the Docker API: stdout and stderr (a multiplexed stream unless the container has a TTY).
        None when the Docker API cannot give them (the Unraid API is tried then)."""
        name = (c.get("names") or ["?"])[0].lstrip("/")
        params: dict[str, Any] = {"stdout": 1, "stderr": 1, "timestamps": 1}
        start = parse_iso(since) if since else None
        if start:
            params["since"] = int(start.timestamp())  # whole seconds: the overlap is stored once (same key)
        else:
            params["tail"] = 200
        try:
            r = await self.client.docker.get(f"/containers/{name}/logs", params=params)
        except httpx.HTTPError as exc:
            self.status["sections"]["docker_logs"] = {"ok": False, "error": f"Docker API logs: {type(exc).__name__}: {exc}"[:300]}
            return None
        if r.status_code != 200:
            hint = " - set CONTAINERS=1 on the socket proxy" if r.status_code == 403 else ""
            self.status["sections"]["docker_logs"] = {"ok": False, "error": f"Docker API logs: HTTP {r.status_code}{hint}"}
            return None
        self.status["sections"].pop("docker_logs", None)
        out = parse_docker_log_stream(r.content)
        if out:
            newest = max(out, key=lambda x: parse_iso(x[0]) or datetime.min.replace(tzinfo=timezone.utc))[0]
            if parse_iso(newest):
                self.log_cursors[c["id"]] = newest
        return out

    SYSLOG_CHUNK = 2000  # lines per logFile query
    SYSLOG_MAX = 20000  # lines read in one poll; the rest follows on the next one

    async def _syslog_read(self, path: str, start: int, count: int) -> tuple[list[str], int]:
        """``count`` lines of a file in /var/log from line ``start`` (1-based) and its line count."""
        q = ("query($path: String!, $lines: Int, $start: Int) { logFile(path: $path, lines: $lines, startLine: $start) "
             "{ totalLines startLine content } }")
        d = (await self.client.query(q, {"path": path, "lines": count, "start": start})).get("logFile") or {}
        lines = (d.get("content") or "").split("\n")
        if lines and lines[-1] == "":  # a trailing newline is no line
            lines.pop()
        return lines[:count], int(d.get("totalLines") or 0)

    async def poll_syslog(self) -> None:
        """/var/log/syslog, kept track of by line number. Unraid rotates it to syslog.1: the line read last must still
        be at its number, otherwise the rest of the old file is read from syslog.1 and the new one from line 1."""
        try:
            _, total = await self._syslog_read("/var/log/syslog", 1, 1)
        except GraphQLError as exc:
            self.status["sections"]["syslog"] = {"ok": False, "error": str(exc)}
            return
        warning = None
        budget = [self.SYSLOG_MAX]
        if not self.syslog_line:
            # first read since the start: the newest lines (stored ones are dropped by uid); after a rotation to an
            # empty file: all of it
            await self._syslog_forward("/var/log/syslog", 1 if self.syslog_started else max(1, total - 300), total, budget)
            self.syslog_started = True
        else:
            first: list[str] = []
            if total >= self.syslog_line:
                first, total = await self._syslog_read("/var/log/syslog", self.syslog_line, 1)
            if first and first[0] == self.syslog_anchor:
                await self._syslog_forward("/var/log/syslog", self.syslog_line + 1, total, budget)
            else:  # rotated
                old_line, old_anchor = self.syslog_line, self.syslog_anchor
                try:
                    head, old_total = await self._syslog_read("/var/log/syslog.1", old_line, 1)
                except GraphQLError:
                    head, old_total = [], 0
                if head and head[0] == old_anchor:
                    if not await self._syslog_forward("/var/log/syslog.1", old_line + 1, old_total, budget):
                        warning = f"syslog rotated: over {self.SYSLOG_MAX} lines in the old file not read"
                else:
                    warning = "syslog rotated and the rotated file (syslog.1) did not hold the line read last - " \
                              "lines written just before the rotation may be missing"
                log.info("unraid %s: syslog rotated", self.name)
                self.syslog_line, self.syslog_anchor = 0, None
                await self._syslog_forward("/var/log/syslog", 1, total, budget)
        if warning:
            log.warning("unraid %s: %s", self.name, warning)
            self.status["sections"]["syslog"] = {"ok": True, "warning": warning, "warned": time.time()}
        else:  # a warning stays visible for a day
            prev = self.status["sections"].get("syslog") or {}
            keep = prev.get("warning") and time.time() - (prev.get("warned") or 0) < 86400
            self.status["sections"]["syslog"] = {"ok": True, **({"warning": prev["warning"], "warned": prev["warned"]} if keep else {})}

    async def _syslog_forward(self, path: str, start: int, total: int, budget: list[int]) -> bool:
        """Read and store lines ``start``..``total`` of ``path`` in chunks, while ``budget`` (lines left this poll)
        lasts; the position is kept, so the rest follows on the next poll. False = stopped by the budget."""
        tz = _local_tz(self.settings.timezone)
        main = path == "/var/log/syslog"
        while start <= total:
            if budget[0] <= 0:
                return False
            lines, _ = await self._syslog_read(path, start, min(self.SYSLOG_CHUNK, total - start + 1, budget[0]))
            if not lines:
                break
            budget[0] -= len(lines)
            for offset, line in enumerate(lines):
                await self._syslog_line(start + offset, line, tz)
            start += len(lines)
            if main:
                self.syslog_line, self.syslog_anchor = start - 1, lines[-1]
        return True

    async def _syslog_line(self, number: int, line: str, tz: Any) -> None:
        if not line.strip():
            return
        ev = parse_line(f"<14>{line}", sender=self.name, local_tz=tz)
        if not ev:
            return
        if ev["source"] in ("system",):
            ev["source"] = "unraid"
        ev["host"] = self.name
        # line number + text: the same line read again (also from syslog.1, where it keeps its number) is stored once
        ev["uid"] = "usys:" + hashlib.sha1(f"{self.sid}|{number}|{line}".encode()).hexdigest()
        self.writer.put(ev)
        if problem := storage.zfs_problem(ev.get("program"), ev.get("message") or ""):
            await raise_alert("unraid_zfs", "high", f"{self.name}: {problem}", f"unraid_zfs:{self.sid}:{problem}",
                              description=(ev.get("message") or "")[:1000])

    # ----------------------------------------------------- docker statistics ---
    async def poll_docker_stats(self) -> None:
        r = await self.client.docker.get("/containers/json")
        r.raise_for_status()
        containers = r.json()
        sem = asyncio.Semaphore(6)
        stats: list[dict[str, Any]] = []

        async def one(c: dict[str, Any]) -> None:
            name = (c.get("Names") or ["?"])[0].lstrip("/")
            async with sem:
                try:
                    s = (await self.client.docker.get(f"/containers/{c['Id']}/stats", params={"stream": "false"})).json()
                except (httpx.HTTPError, ValueError):
                    return
            cpu, pre = s.get("cpu_stats") or {}, s.get("precpu_stats") or {}
            cpu_delta = (cpu.get("cpu_usage") or {}).get("total_usage", 0) - (pre.get("cpu_usage") or {}).get("total_usage", 0)
            sys_delta = (cpu.get("system_cpu_usage") or 0) - (pre.get("system_cpu_usage") or 0)
            # share of the whole CPU (system_cpu_usage counts all threads): 100 % = every thread busy, so the
            # containers add up to at most 100 % like the server's own CPU graph (docker stats: 100 % = one thread)
            cpu_pct = cpu_delta / sys_delta * 100 if sys_delta > 0 and cpu_delta >= 0 else 0.0
            mem = s.get("memory_stats") or {}
            mem_used = (mem.get("usage") or 0) - ((mem.get("stats") or {}).get("inactive_file") or (mem.get("stats") or {}).get("cache") or 0)
            nets = s.get("networks") or {}
            stats.append({"name": name, "image": c.get("Image"), "state": c.get("State"), "status": c.get("Status"),
                          "cpu_pct": round(cpu_pct, 2), "mem_bytes": max(0, mem_used), "mem_limit": mem.get("limit"),
                          "rx_bytes": sum(n.get("rx_bytes", 0) for n in nets.values()),
                          "tx_bytes": sum(n.get("tx_bytes", 0) for n in nets.values()),
                          "pids": (s.get("pids_stats") or {}).get("current")})

        await asyncio.gather(*(one(c) for c in containers))
        await self.store_docker_stats(stats)

    async def poll_docker_stats_api(self) -> None:
        """CPU / memory per running container from the Unraid API (subscription, API 4.29+).

        ``docker stats`` emits one line per container about every two seconds; the first line of a container can
        show 0 % CPU (no previous sample yet), so we wait for the second one, at most 15 seconds."""
        if self.status["sections"].get("docker_stats", {}).get("unsupported") and not self.due("docker_stats_retry", 3600):
            return
        containers = await db.get_snapshot(f"unraid:{self.sid}:docker") or []
        running = {_short_id(c.get("id")): c for c in containers if c.get("state") == "RUNNING" and c.get("id")}
        if not running:
            await self.store_docker_stats([])
            return
        seen: dict[str, list[dict[str, Any]]] = {}
        done = 0

        def enough(results: list[dict[str, Any]]) -> bool:
            nonlocal done
            for r in results[done:]:
                st = r.get("dockerContainerStats") or {}
                seen.setdefault(_short_id(st.get("id")), []).append(st)
            done = len(results)
            return all(len(seen.get(cid, [])) >= 2 for cid in running)

        try:
            await self.client.subscribe(QUERIES["docker_stats"], enough, timeout=15)
        except GraphQLError as exc:
            unsupported = "dockerContainerStats" in str(exc) or "Cannot query field" in str(exc)
            self.status["sections"]["docker_stats"] = {
                "ok": False, "unsupported": unsupported,
                "error": "needs Unraid API 4.29 or newer" if unsupported else str(exc)}
            return
        except (OSError, asyncio.TimeoutError, websockets.WebSocketException) as exc:
            self.status["sections"]["docker_stats"] = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
            return
        # the API reports docker stats' CPU % (100 % = one thread): as a share of the whole CPU like the server's graph
        threads = self.threads or 1
        stats = []
        for cid, c in running.items():
            samples = seen.get(cid)
            if not samples:
                continue
            st = samples[-1]
            net_rx, net_tx = _io_pair(st.get("netIO"))
            blk_r, blk_w = _io_pair(st.get("blockIO"))
            stats.append({"name": (c.get("names") or ["?"])[0].lstrip("/"), "image": c.get("image"), "state": c.get("state"),
                          "status": c.get("status"), "cpu_pct": round((_num(st.get("cpuPercent")) or 0.0) / threads, 2),
                          "mem_bytes": _size(str(st.get("memUsage") or "").split("/")[0]) or 0,
                          "mem_limit": _size((str(st.get("memUsage") or "").split("/") + [""])[1]),
                          "mem_pct": round(_num(st.get("memPercent")) or 0.0, 2),
                          "rx_bytes": net_rx, "tx_bytes": net_tx, "block_read": blk_r, "block_write": blk_w})
        await self.store_docker_stats(stats)

    async def store_docker_stats(self, stats: list[dict[str, Any]]) -> None:
        stats.sort(key=lambda x: -x["cpu_pct"])
        await self.snap("docker_stats", stats)
        rows = []
        for st in stats:
            rows.append(("container_cpu_pct", f"{self.sid}:{st['name']}", st["cpu_pct"]))
            rows.append(("container_mem_bytes", f"{self.sid}:{st['name']}", float(st["mem_bytes"])))
        await db.add_metrics(rows)
        self.status["sections"]["docker_stats"] = {"ok": True}


def net_label(name: str, docker_nets: dict[str, str]) -> str | None:
    """Readable chart label for a network interface; None = leave out.

    veth* are the host ends of container network cables (one per container, random names Docker gives no mapping
    for) - added up as one line; per-container traffic is in the Docker tab. br-<id> is a Docker network bridge."""
    if not name or name == "lo":
        return None
    if name.startswith("veth"):
        return "containers (all veth)"
    if name in docker_nets:
        return f"docker: {docker_nets[name]}"
    if name.startswith("br-"):
        return f"docker: {name}"
    if name == "docker0":
        return "docker: bridge"
    return name


def interface_names(networks: list[dict[str, Any]]) -> dict[str, str]:
    """Docker bridge networks -> {interface: network name}: 'br-' + the first 12 characters of the network id, or the
    bridge name set in its options (docker0 for the default 'bridge' network, br0 for Unraid's custom network)."""
    out: dict[str, str] = {}
    for n in networks:
        if str(n.get("driver") or "") != "bridge" or not n.get("id"):
            continue
        opts = n.get("options") if isinstance(n.get("options"), dict) else {}
        iface = opts.get("com.docker.network.bridge.name") or f"br-{str(n['id'])[:12]}"
        out[iface] = str(n.get("name") or iface)
    return out


def _short_id(value: Any) -> str:
    """'<server id>:<container id>' (PrefixedID) -> container id."""
    return str(value or "").rsplit(":", 1)[-1]


_UNITS = {"b": 1, "kb": 1e3, "mb": 1e6, "gb": 1e9, "tb": 1e12, "kib": 1024, "mib": 1024 ** 2, "gib": 1024 ** 3, "tib": 1024 ** 4}


def _size(text: Any) -> int | None:
    """Sizes as docker stats prints them: '512MiB', '1.2GB', '0B'."""
    m = re.match(r"\s*([\d.]+)\s*([kmgt]?i?b)\s*$", str(text or ""), re.I)
    return int(float(m[1]) * _UNITS[m[2].lower()]) if m and m[2].lower() in _UNITS else None


def _io_pair(text: Any) -> tuple[int | None, int | None]:
    a, _, b = str(text or "").partition("/")
    return _size(a), _size(b)


def parse_docker_log_stream(raw: bytes) -> list[tuple[str, str, str]]:
    """(timestamp, message, stream) per line of a Docker API log answer with timestamps=1: the multiplexed format
    (an 8-byte header per frame: stream 1 = stdout, 2 = stderr, then the size) or plain text (a container with a TTY).
    A line split over two frames is joined again."""
    frames: list[tuple[str, bytes]] = []
    i = 0
    while i + 8 <= len(raw) and raw[i] in (0, 1, 2) and raw[i + 1:i + 4] == b"\x00\x00\x00":
        size = struct.unpack(">I", raw[i + 4:i + 8])[0]
        frames.append(("stderr" if raw[i] == 2 else "stdout", raw[i + 8:i + 8 + size]))
        i += 8 + size
    if not frames:
        frames = [("stdout", raw)]
    buf: dict[str, bytes] = {}
    out: list[tuple[str, str, str]] = []
    for stream, chunk in frames:
        data = buf.pop(stream, b"") + chunk
        *full, rest = data.split(b"\n")
        if rest:
            buf[stream] = rest
        for line in full:
            text = line.decode("utf-8", errors="replace").rstrip("\r")
            if text:
                ts_s, _, msg = text.partition(" ")
                out.append((ts_s, msg, stream))
    for stream, rest in buf.items():
        text = rest.decode("utf-8", errors="replace").rstrip("\r")
        if text:
            ts_s, _, msg = text.partition(" ")
            out.append((ts_s, msg, stream))
    return out


def _parse_ts(value: Any) -> datetime:
    if value is None:
        return datetime.now(timezone.utc)
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value / 1000 if value > 1e11 else value, tz=timezone.utc)
    s = str(value)
    if s.isdigit():
        return _parse_ts(int(s))
    return parse_iso(s) or datetime.now(timezone.utc)


def _local_tz(name: str):
    from zoneinfo import ZoneInfo
    try:
        return ZoneInfo(name)
    except Exception:  # noqa: BLE001
        return timezone.utc


class UnraidManager:
    """Keeps one poller per configured (enabled) Unraid server, re-reading the list from the database."""

    def __init__(self, settings: Settings, writer: EventWriter) -> None:
        self.settings = settings
        self.writer = writer
        self.pollers: dict[int, UnraidServerPoller] = {}
        self.signatures: dict[int, tuple] = {}

    async def bootstrap_from_env(self) -> None:
        """Legacy: import UNRAID_* environment variables once; encrypt any plaintext stored keys."""
        for r in await db.pool().fetch("SELECT id, api_key FROM unraid_servers"):
            if r["api_key"] and not crypto.is_encrypted(r["api_key"]):
                await db.pool().execute("UPDATE unraid_servers SET api_key = $2 WHERE id = $1", r["id"], crypto.encrypt(r["api_key"]))
        s = self.settings
        if s.unraid_url and s.unraid_api_key:
            exists = await db.pool().fetchval("SELECT count(*) FROM unraid_servers WHERE url = $1", s.unraid_url)
            if not exists:
                await db.pool().execute(
                    "INSERT INTO unraid_servers (name, url, api_key, verify_ssl, docker_url) VALUES ($1, $2, $3, $4, $5)",
                    s.unraid_name or "Unraid", s.unraid_url, crypto.encrypt(s.unraid_api_key), s.unraid_verify_ssl,
                    s.unraid_docker_url or None)
                log.warning("imported Unraid server %s from UNRAID_* environment variables into the encrypted settings "
                            "store - remove them from your compose/.env file and manage servers under Settings", s.unraid_url)

    async def run(self) -> None:
        await self.bootstrap_from_env()
        while True:
            try:
                rows = await db.pool().fetch("SELECT * FROM unraid_servers WHERE enabled ORDER BY id")
                wanted = {r["id"]: dict(r) for r in rows}
                for sid in list(self.pollers):
                    if sid not in wanted or self.signatures[sid] != _sig(wanted[sid]):
                        await self.pollers.pop(sid).client.close()
                for sid, srv in wanted.items():
                    if sid not in self.pollers:
                        self.pollers[sid] = UnraidServerPoller(srv, self.settings, self.writer)
                        self.signatures[sid] = _sig(srv)
                    self.pollers[sid].server = srv  # storage preferences apply without a restart
                await asyncio.gather(*(p.poll() for p in self.pollers.values()), return_exceptions=True)
                await db.set_snapshot("unraid_status", {str(sid): {"name": p.name, **p.status} for sid, p in self.pollers.items()})
            except Exception:  # noqa: BLE001
                log.exception("unraid manager loop failed")
            await asyncio.sleep(15)


def _sig(s: dict[str, Any]) -> tuple:
    return (s["url"], s["api_key"], s["verify_ssl"], s.get("docker_url"), s.get("collect_logs"), s["name"])


async def test_connection(url: str, api_key: str, verify_ssl: bool, docker_url: str | None,
                          nut_target: str = "") -> dict[str, Any]:
    client = UnraidClient({"url": url, "api_key": crypto.encrypt(api_key) if api_key else "", "verify_ssl": verify_ssl,
                           "docker_url": docker_url})
    out: dict[str, Any] = {}
    try:
        d = await client.query("{ info { os { hostname release } versions { core { unraid api } } } }")
        out["graphql"] = {"ok": True, "info": d.get("info")}
    except (GraphQLError, httpx.HTTPError, OSError) as exc:
        out["graphql"] = {"ok": False, "error": str(exc)}
    if client.docker:
        try:
            r = await client.docker.get("/version")
            out["docker"] = {"ok": r.status_code == 200, "version": r.json().get("Version") if r.status_code == 200 else r.text[:200]}
            if r.status_code == 200:  # stats need the container list too (socket proxy: CONTAINERS=1)
                c = await client.docker.get("/containers/json")
                if c.status_code != 200:
                    out["docker"] = {"ok": False, "error": f"version OK, but listing containers gives HTTP {c.status_code}"
                                                           f"{' - set CONTAINERS=1 on the socket proxy' if c.status_code == 403 else ''}"}
        except (httpx.HTTPError, OSError, ValueError) as exc:
            out["docker"] = {"ok": False, "error": str(exc)}
    if nut_target.strip().lower() not in ("", "off"):
        ups, host, port = nut.parse_target(nut_target, urlsplit(url).hostname)
        try:
            found = await nut.read_ups(host, port, ups)
            out["nut"] = {"ok": bool(found), "ups": [f"{u['name']} ({u['model']}): {u['status']}" for u in found],
                          **({} if found else {"error": "connected, but no UPS listed"})}
        except (OSError, ConnectionError, asyncio.TimeoutError) as exc:
            out["nut"] = {"ok": False, "error": f"{host}:{port}: {type(exc).__name__} {exc}"}
    await client.close()
    return out
