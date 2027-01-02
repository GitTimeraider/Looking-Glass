"""What Looking Glass stores besides the logs, for the AI analyst: a catalogue of every metric (graph) and snapshot (the
latest state read from a system), and the two tools that read them.

The catalogue is part of the analyst's instructions (``ai.SCHEMA_DOC``): a metric or snapshot missing here is stored, but
the model does not know it exists. tests/test_ai_data.py compares it with what the pollers write, so something new has
to be added here too.
"""
from __future__ import annotations

import fnmatch
import json
import math
import re
from datetime import datetime, timedelta, timezone
from typing import Any

from . import db

SERVER = "<server id>"
# name -> (unit, label, what). label: what the ``labels`` column holds ('' = nothing). Unit 'counter' = a total that
# only goes up until its source restarts: the increase says something, the value itself does not
METRICS: dict[str, tuple[str, str, str]] = {
    # OPNsense
    "cpu_used_pct": ("%", "", ""),
    "cpu_user_pct": ("%", "", ""),
    "cpu_system_pct": ("%", "", ""),
    "cpu_interrupt_pct": ("%", "", ""),
    "memory_used_pct": ("%", "", ""),
    "swap_used_pct": ("%", "", ""),
    "zfs_arc_pct": ("%", "", "ZFS cache, share of the memory"),
    "load1": ("load", "", ""),
    "pf_states": ("states", "", "firewall connections"),
    "pf_states_pct": ("%", "", "of the state table limit"),
    "disk_used_pct": ("%", "mount point", ""),
    "temperature": ("°C", "sensor", ""),
    "db_size_bytes": ("bytes", "", "the Looking Glass database"),
    "if_rx_bps": ("bit/s", "interface", ""),
    "if_tx_bps": ("bit/s", "interface", ""),
    "if_received_errors": ("counter", "interface", ""),
    "if_send_errors": ("counter", "interface", ""),
    "if_dropped_packets": ("counter", "interface", ""),
    "gateway_delay_ms": ("ms", "gateway", ""),
    "gateway_stddev_ms": ("ms", "gateway", "jitter"),
    "gateway_loss_pct": ("%", "gateway", ""),
    "gateway_up": ("1/0", "gateway", "average = availability"),
    "wg_peers_online": ("peers", "", "WireGuard"),
    "wg_peer_rx_bytes": ("counter", "<interface>:<peer>", "WireGuard, bytes"),
    "wg_peer_tx_bytes": ("counter", "<interface>:<peer>", "WireGuard, bytes"),
    # Unraid
    "unraid_cpu_pct": ("%", SERVER, ""),
    "unraid_core_pct": ("%", f"{SERVER}:<thread>", ""),
    "unraid_cpu_power_w": ("W", SERVER, ""),
    "unraid_mem_pct": ("%", SERVER, ""),
    "unraid_swap_pct": ("%", SERVER, ""),
    "unraid_temp": ("°C", f"{SERVER}:<sensor>", "'CPU package' and the board's sensors"),
    "unraid_net_rx_bps": ("bit/s", f"{SERVER}:<interface>", "also per Docker network"),
    "unraid_net_tx_bps": ("bit/s", f"{SERVER}:<interface>", "also per Docker network"),
    "unraid_array_used_pct": ("%", SERVER, ""),
    "unraid_pool_used_pct": ("%", f"{SERVER}:<array or pool>", ""),
    "unraid_disk_used_pct": ("%", f"{SERVER}:<disk>", ""),
    "unraid_share_used_pct": ("%", f"{SERVER}:<share>", "of the space the share can use"),
    "unraid_disk_temp": ("°C", f"{SERVER}:<disk>", ""),
    "unraid_group_spinning": ("disks", f"{SERVER}:<array or pool>", "disks spun up"),
    "unraid_containers_running": ("containers", SERVER, ""),
    "unraid_containers_total": ("containers", SERVER, ""),
    "unraid_ups_charge": ("%", f"{SERVER}:<ups>", "battery"),
    "unraid_ups_load": ("%", f"{SERVER}:<ups>", ""),
    "container_cpu_pct": ("%", f"{SERVER}:<container>", "of the whole CPU"),
    "container_mem_bytes": ("bytes", f"{SERVER}:<container>", ""),
    # UniFi
    "unifi_clients": ("clients", "wifi | wired", ""),
    "unifi_devices_online": ("devices", "", "access points / switches"),
    "unifi_ssid_clients": ("clients", "SSID", ""),
    "unifi_ap_clients": ("clients", "AP name", ""),
    "unifi_wifi_satisfaction": ("%", "", "average of the Wi-Fi clients"),
    "unifi_device_cpu": ("%", "device name", ""),
    "unifi_device_mem": ("%", "device name", ""),
    "unifi_device_rx_bps": ("bit/s", "device name", ""),
    "unifi_device_tx_bps": ("bit/s", "device name", ""),
}

# snapshots.key -> what its data holds; <...> = a variable part
SNAPSHOTS: dict[str, str] = {
    "system": "OPNsense resources, versions, disks, temperatures",
    "activity": "OPNsense top processes",
    "gateways": "WAN gateways now",
    "interfaces": "OPNsense interfaces with addresses and counters",
    "services": "OPNsense services",
    "firmware": "OPNsense version and updates",
    "arp": "ARP table",
    "leases_<kea|dnsmasq|isc>": "DHCP leases",
    "vpn": "{wireguard {interfaces[], peers[] (name, endpoint, latest handshake, transfer), online}, openvpn[], ipsec[], "
           "errors}: VPN sessions now",
    "nat_rules": "port forwards [{interface, protocol, destination_port, target, local-port, descr}]; empty when there "
                 "are none or the API may not read them",
    "rule_labels": "{firewall rule id: description}: the names behind events.data.rid. The rules themselves (their "
                   "source, destination, order) are not stored",
    "blocklists": "per blocklist (CrowdSec, Q-Feeds ...): its pf tables with their size, the rules using it and packets "
                  "blocked since the rules were loaded",
    "unbound_totals": "DNS totals",
    "qfeeds_stats": "Q-Feeds",
    "poller_status": "per OPNsense API call: ok, error, last",
    "crowdsec_status": "OPNsense plugin: number of alerts / decisions",
    "crowdsec_decisions": "OPNsense plugin: decisions in force",
    "crowdsec_lapi_decisions": "CrowdSec in Docker: decisions in force",
    "crowdsec_lapi_metrics": "CrowdSec in Docker: logs read, AppSec, bouncers",
    "crowdsec_lapi:status": "CrowdSec in Docker: connection",
    "crowdsec_shared": "whether both CrowdSecs share one Local API (for all CrowdSec questions prefer the crowdsec_status "
                       "tool)",
    "block_sync": "last sync of the addresses blocked from Looking Glass, with errors per place",
    "swag:status": "SWAG log files: how far each was read, last line, errors; honeypot traps",
    "unifi:devices": "APs / switches: state, model, firmware, upgradable, cpu, mem, clients, ports[], radios[]",
    "unifi:clients": "connected now: mac, ip, alias, hostname, wired, ssid, ap, switch, port, signal, satisfaction, "
                     "tx/rx_bytes",
    "unifi:health": "UniFi health per subsystem",
    "unifi:rogue": "neighbouring APs; evil_twin = foreign AP using one of your SSIDs",
    "unifi:status": "controller connection",
    "unifi:sysinfo": "controller version and update",
    "unraid_status": "{server id: {name, ok, error, sections}}: the name behind a server id in metrics labels, snapshot "
                     "keys and container_baseline.server_id",
    "unraid:<server id>:info": "hardware and versions",
    "unraid:<server id>:metrics": "CPU, memory, network now",
    "unraid:<server id>:temps": "sensors",
    "unraid:<server id>:storage": "array and pools with their disks, spin state, parity check; sizes in kB of 1000 bytes",
    "unraid:<server id>:array": "the array as Unraid reports it; sizes in kB of 1000 bytes",
    "unraid:<server id>:disks": "SMART per disk, 'checked' = when",
    "unraid:<server id>:docker": "containers",
    "unraid:<server id>:docker_stats": "CPU / memory / network per container now",
    "unraid:<server id>:restarts": "{container: {last_hour, last}}: starts and crashes",
    "unraid:<server id>:held": "containers stopped / paused from Looking Glass, by whom and why",
    "unraid:<server id>:notifications": "unread Unraid notifications",
    "unraid:<server id>:vms": "virtual machines",
    "unraid:<server id>:ups": "UPS",
    "unraid:<server id>:shares": "shares with their size in kB of 1000 bytes",
    "backrest:config": "plans with schedule / retention, repositories",
    "backrest:summary": "30-day figures per plan and repository",
    "backrest:status": "connection",
    "bichon:state": "mail accounts with sync state, archive totals",
    "bichon:status": "connection",
    "backup_jobs:<source>": "jobs with schedule and overdue threshold_s",
}


def doc() -> str:
    """The catalogue as text for the instructions: metrics with the same kind of label on one line."""
    by_label: dict[str, list[str]] = {}
    for name, (unit, label, what) in METRICS.items():
        by_label.setdefault(label, []).append(f"{name} ({unit}{', ' + what if what else ''})")
    metrics = "\n".join(f"  labels {label or chr(39) * 2}: {', '.join(items)}" for label, items in by_label.items())
    snaps = "\n".join(f"  {key}: {what}" for key, what in SNAPSHOTS.items())
    return ("metrics(ts, name, labels, value)  -- the history behind every graph; the metrics_history tool sums it up. "
            "counter = only the increase says something. Names per kind of label:\n" + metrics
            + "\nsnapshots(key, ts, data jsonb)  -- the latest state only (ts = when it was read). Keys:\n" + snaps)


# ------------------------------------------------------------ metrics_history ---
MAX_SERIES = 40
POINT_SERIES = 6  # the course over time is only added for at most this many series
BUCKETS = 48


def _wanted(names: Any) -> tuple[list[str], list[str]]:
    """(known metric names, what is no metric) of a list or comma separated text; * and ? are allowed."""
    items = names if isinstance(names, (list, tuple)) else re.split(r"[,\s]+", str(names or ""))
    known: list[str] = []
    unknown: list[str] = []
    for item in (str(i).strip() for i in items):
        if item:
            hits = fnmatch.filter(METRICS, item)
            known += hits
            if not hits:
                unknown.append(item)
    return list(dict.fromkeys(known)), unknown


def _round(v: float | None) -> float | None:
    return None if v is None else round(v) if abs(v) >= 1000 else round(v, 2)


def summarise(rows: list[dict[str, Any]], counter: bool) -> dict[str, Any]:
    """The figures of one series from its time slots [{t, avg, min, max, n, first, last}], oldest first."""
    if counter:
        # a total that starts again at 0 after a restart: only what was added counts
        inc = rows[0]["max"] - rows[0]["min"]
        for a, b in zip(rows, rows[1:]):
            inc += b["max"] - a["max"] if b["max"] >= a["max"] else b["max"]
        return {"increase": _round(inc)}
    n = sum(r["n"] for r in rows)
    peak = max(rows, key=lambda r: r["max"])
    out = {"avg": _round(sum(r["avg"] * r["n"] for r in rows) / n), "min": _round(min(r["min"] for r in rows)),
           "max": _round(peak["max"]), "max_around": peak["t"], "first": _round(rows[0]["first"]),
           "last": _round(rows[-1]["last"])}
    if len(rows) >= 4 and rows[-1]["t"] - rows[0]["t"] >= timedelta(hours=20):  # least squares; a shorter one says nothing
        x0 = rows[0]["t"]
        xs = [(r["t"] - x0).total_seconds() / 86400 for r in rows]
        mx, my = sum(xs) / len(xs), sum(r["avg"] for r in rows) / len(rows)
        var = sum((x - mx) ** 2 for x in xs)
        if var:
            out["trend_per_day"] = _round(sum((x - mx) * (r["avg"] - my) for x, r in zip(xs, rows)) / var)
    return out


async def server_names() -> dict[str, str]:
    return {str(r["id"]): r["name"] for r in await db.pool().fetch("SELECT id, name FROM unraid_servers ORDER BY id")}


def _server_ids(names: dict[str, str], server: Any) -> list[str]:
    """The ids of the servers meant by a name (or a part of it) or an id."""
    q = str(server).strip().lower()
    return [i for i, n in names.items() if q in (i, n.lower())] or [i for i, n in names.items() if q in n.lower()]


async def metrics_history(names: Any = None, hours: float = 24, label: str | None = None,
                          server: Any = None) -> dict[str, Any]:
    hours = float(hours or 24)
    if not math.isfinite(hours):
        raise ValueError("hours must be a number")
    hours = min(max(hours, 0.25), 24 * 3650)
    pool = db.pool()
    known, unknown = _wanted(names)
    if not known:
        rows = {r["name"]: r for r in await pool.fetch(
            "SELECT name, count(DISTINCT labels) series, max(ts) last FROM metrics WHERE ts > now() - interval '24 hours' "
            "GROUP BY 1")}
        out: dict[str, Any] = {"metrics_with_data_in_24_hours": [
            {"name": n, "unit": u, "label": lab, **({"what": what} if what else {}), "series": rows[n]["series"],
             "last": rows[n]["last"]} for n, (u, lab, what) in METRICS.items() if n in rows]}
        if unknown:
            out["error"] = f"no such metric: {', '.join(unknown)} - choose from the list"
        return out
    servers = await server_names()
    cond, args = "", [known, hours * 3600, max(60.0, hours * 3600 / BUCKETS)]
    if label:
        args.append(str(label))
        cond += f" AND strpos(lower(labels), lower(${len(args)})) > 0"
    if server not in (None, ""):
        ids = _server_ids(servers, server)
        if not ids:
            return {"error": f"no Unraid server '{server}'", "servers": servers}
        known = [n for n in known if METRICS[n][1].startswith(SERVER)]
        if not known:
            return {"error": "server only applies to the Unraid and container metrics"}
        args[0] = known
        args.append(ids)
        cond += f" AND split_part(labels, ':', 1) = ANY(${len(args)}::text[])"
    async with db.heavy(hours), pool.acquire() as conn:
        rows = await conn.fetch(
            "SELECT name, labels, to_timestamp(floor(extract(epoch FROM ts) / $3::float8) * $3::float8) t, avg(value) avg, "
            "min(value) min, max(value) max, count(*) n, (min(ARRAY[extract(epoch FROM ts)::float8, value]))[2] first, "
            "(max(ARRAY[extract(epoch FROM ts)::float8, value]))[2] last FROM metrics WHERE name = ANY($1::text[]) "
            f"AND ts > now() - make_interval(secs => $2){cond} GROUP BY 1, 2, 3 ORDER BY 1, 2, 3", *args)
    grouped: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for r in rows:
        grouped.setdefault((r["name"], r["labels"]), []).append(dict(r))
    out = {"hours": hours}
    if unknown:
        out["no_such_metric"] = unknown
    if not grouped:
        out["error"] = "no samples in this period for these metrics / this label (not collected, or older than the metrics retention)"
        return out
    per_name: dict[str, list[dict[str, Any]]] = {}
    for (name, labels), slots in grouped.items():
        unit, kind, what = METRICS[name]
        item: dict[str, Any] = {"metric": name, "unit": unit, **({"what": what} if what else {})}
        if kind.startswith(SERVER):
            sid, _, rest = labels.partition(":")
            item["server"] = servers.get(sid, sid)
            labels = rest
        if labels:
            item["label"] = labels
        item.update(summarise(slots, unit == "counter"), _slots=slots)
        per_name.setdefault(name, []).append(item)
    keep = max(3, MAX_SERIES // len(per_name))
    series, left_out = [], {}
    for name, items in per_name.items():
        items.sort(key=lambda i: -(i.get("max") if i.get("max") is not None else i.get("increase") or 0))
        series += items[:keep]
        if len(items) > keep:
            left_out[name] = len(items) - keep
    for item in series:
        slots = item.pop("_slots")
        if len(series) <= POINT_SERIES and item["unit"] != "counter":
            item["points"] = [[r["t"].strftime("%Y-%m-%d %H:%M"), _round(r["avg"]), _round(r["max"])] for r in slots]
    if len(series) <= POINT_SERIES:
        out["points"] = "[time UTC, average, maximum] per time slot"
    if left_out:
        out["left_out"] = {"series": left_out, "note": "the ones with the highest peak are listed; narrow with label / server"}
    out["series"] = series
    return out


# -------------------------------------------------------------- unraid_status ---
FITS = 36000  # characters: below the limit at which a tool result is cut off (ai._dump)
_DISK = ("name", "device", "role", "status", "size", "temp", "numErrors", "used_pct", "fsFree", "fsType", "spin")
_SMART = ("name", "device", "vendor", "size", "type", "smartStatus", "temperature", "group")
_GROUP = ("name", "kind", "excluded", "size", "used", "free", "used_pct", "disks", "spinning", "max_temp", "errors", "problems")


def _pick(row: Any, keys: tuple[str, ...]) -> dict[str, Any]:
    return {k: row[k] for k in keys if isinstance(row, dict) and row.get(k) not in (None, "", [])}


def _rows(value: Any) -> list[dict[str, Any]]:
    return [x for x in value if isinstance(x, dict)] if isinstance(value, list) else []


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _when(epoch: Any) -> str | None:
    try:
        return datetime.fromtimestamp(float(epoch), timezone.utc).strftime("%Y-%m-%d %H:%M")
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def containers(snap: dict[str, Any]) -> list[dict[str, Any]]:
    """The container list with its usage, restarts and holds in one row each; the ones with a problem first."""
    stats = {s.get("name"): s for s in _rows(snap.get("docker_stats"))}
    restarts, held = _dict(snap.get("restarts")), _dict(snap.get("held"))
    out = []
    for c in _rows(snap.get("docker")):
        name = str((c.get("names") or ["?"])[0]).lstrip("/")
        st, rs = stats.get(name) or {}, _dict(restarts.get(name))
        row: dict[str, Any] = {"name": name, **_pick(c, ("image", "state", "status")), "autostart": bool(c.get("autoStart"))}
        ports = sorted({f"{p.get('publicPort')}->{p.get('privatePort')}/{str(p.get('type') or 'tcp').lower()}"
                        for p in _rows(c.get("ports")) if p.get("publicPort")})
        if ports:
            row["published_ports"] = ports
        row.update(_pick(st, ("cpu_pct", "mem_bytes")))
        if rs.get("last_hour"):
            row["starts_last_hour"], row["last_start"] = rs["last_hour"], _when(rs.get("last"))
        if name in held:
            row["stopped_from_looking_glass"] = held[name]
        row["problem"] = bool("unhealthy" in str(c.get("status") or "") or (rs.get("last_hour") or 0) > 1
                              or (c.get("autoStart") and c.get("state") != "RUNNING" and name not in held))
        out.append(row)
    out.sort(key=lambda r: (not r["problem"], -(r.get("cpu_pct") or 0), r["name"]))
    for r in out:
        if not r["problem"]:
            del r["problem"]
    return out


async def _servers(server: Any = None) -> list[dict[str, Any]]:
    """The servers in use with their snapshots: [{id, name, status, snap, ts}]."""
    pool = db.pool()
    names = {str(r["id"]): r["name"] for r in await pool.fetch("SELECT id, name FROM unraid_servers WHERE enabled ORDER BY id")}
    if server not in (None, ""):
        ids = _server_ids(names, server)
        names = {i: names[i] for i in ids}
    status = _dict(await db.get_snapshot("unraid_status"))
    out = {i: {"id": int(i), "name": n, "status": _dict(status.get(i)), "snap": {}, "ts": {}} for i, n in names.items()}
    for r in await pool.fetch("SELECT key, ts, data FROM snapshots WHERE split_part(key, ':', 1) = 'unraid' "
                              "AND split_part(key, ':', 2) = ANY($1::text[])", list(names)):
        _, sid, key = r["key"].split(":", 2)
        out[sid]["snap"][key], out[sid]["ts"][key] = r["data"], r["ts"]
    return list(out.values())


async def unraid_brief() -> list[dict[str, Any]]:
    """One short line per server (system_status); the rest is in unraid_status."""
    out = []
    for srv in await _servers():
        docker = _rows(srv["snap"].get("docker"))
        out.append({"id": srv["id"], "name": srv["name"], **_pick(srv["status"], ("ok", "error")),
                    "array": _dict(srv["snap"].get("storage")).get("state"),
                    "containers_running": sum(1 for c in docker if c.get("state") == "RUNNING"), "containers": len(docker)})
    return out


def _server(srv: dict[str, Any], container: str | None) -> dict[str, Any]:
    snap, status = srv["snap"], srv["status"]
    metrics = _dict(snap.get("metrics"))
    cpu, mem = _dict(metrics.get("cpu")), _dict(metrics.get("memory"))
    storage, sections = _dict(snap.get("storage")), _dict(status.get("sections"))
    out: dict[str, Any] = {"id": srv["id"], "name": srv["name"], **_pick(status, ("ok", "error"))}
    if status.get("last"):
        out["last_contact"] = _when(status["last"])
    failing = {k: v.get("error") for k, v in sections.items() if isinstance(v, dict) and v.get("ok") is False}
    if failing:
        out["not_available"] = failing
    # a snapshot stays when its part can no longer be read (server off, disks asleep): say which are old
    old = {k: t for k, t in srv["ts"].items() if k != "held" and datetime.now(timezone.utc) - t > timedelta(hours=1)}
    if old:
        out["read_more_than_an_hour_ago"] = old
    rows = containers(snap)
    if container:
        q = str(container).lower()
        out["containers"] = [r for r in rows if q in r["name"].lower() or q in str(r.get("image") or "").lower()]
        return out
    out["cpu_pct"], out["memory"] = cpu.get("percentTotal"), mem
    out["ups"] = snap.get("ups")
    out["vms"] = _rows(_dict(snap.get("vms")).get("domains"))
    out["storage"] = {"state": storage.get("state"), "parity_check": storage.get("parityCheckStatus"), "sizes": "kB of 1000 bytes",
                      "groups": [{**_pick(g, _GROUP), "members": [_pick(d, _DISK) for d in _rows(g.get("members"))]}
                                 for g in _rows(storage.get("groups"))]}
    out["smart"] = [{**_pick(d, _SMART), "checked": _when(d.get("checked"))} for d in _rows(snap.get("disks"))]
    out["sensors"] = {str(s.get("name")): _dict(s.get("current")).get("value")
                      for s in _rows(_dict(snap.get("temps")).get("sensors"))}
    note = _dict(snap.get("notifications"))
    notes = _rows(note.get("list"))
    out["notifications"] = {"overview": note.get("overview"), "unread": [
        _pick(n, ("title", "subject", "description", "importance", "timestamp")) for n in notes[:30]]}
    out["container_count"] = {"running": sum(1 for r in rows if r.get("state") == "RUNNING"), "total": len(rows)}
    out["containers"] = rows
    out["shares"] = _rows(snap.get("shares"))
    out["hardware"] = snap.get("info")
    return out


def _size(value: Any) -> int:
    return len(json.dumps(db.jsonable(value), default=str, ensure_ascii=False))


def fit(servers: list[dict[str, Any]], limit: int = FITS) -> list[str]:
    """Shorten the long lists step by step until the answer fits: cut off at the end it would lose whole servers.
    Returns what was left out."""
    left: list[str] = []

    def step(what: str, change: Any) -> None:
        if _size(servers) > limit:
            for s in servers:
                change(s)
            left.append(what)

    def cut(key: str, n: int) -> Any:
        return lambda s: s.update({key: s.get(key, [])[:n]})

    def busiest(s: dict[str, Any]) -> None:
        rows = s.get("containers", [])
        bad = [r for r in rows if r.get("problem")][:25]
        s["containers"] = bad + [r for r in rows if not r.get("problem")][:10]

    step("hardware details", lambda s: s.pop("hardware", None))
    step("shares beyond the first 10", cut("shares", 10))
    step("notifications beyond the first 5", lambda s: s.get("notifications", {}).update(
        unread=s.get("notifications", {}).get("unread", [])[:5]))
    step("containers other than those with a problem and the 10 busiest", busiest)
    step("disks without a problem", lambda s: [g.update(members=[
        d for d in g.get("members", []) if d.get("numErrors") or d.get("status") not in (None, "DISK_OK", "DISK_NP")])
        for g in s.get("storage", {}).get("groups", [])])
    step("SMART of the healthy disks", lambda s: s.update(smart=[d for d in s.get("smart", []) if d.get("smartStatus") != "OK"]))
    return left


async def unraid_status(server: Any = None, container: str | None = None) -> dict[str, Any]:
    found = await _servers(server)
    if not found:
        names = await server_names()
        if server not in (None, "") and names:
            return {"error": f"no Unraid server '{server}' in use", "servers": names}
        return {"configured": False, "hint": "No Unraid server is connected: Settings › Unraid servers in Looking Glass"}
    servers = [_server(s, container) for s in found]
    left = fit(servers)
    out: dict[str, Any] = {}
    if left:
        out["left_out_to_fit"] = {"what": left, "how_to_see_it": "call again with server and / or container"}
    out["servers"] = servers
    return out
