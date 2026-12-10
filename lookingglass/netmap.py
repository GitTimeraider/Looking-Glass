"""The network map (Infrastructure › Network map): who hangs on what.

With UniFi connected the tree is the real one: gateway › switches / access points (their uplinks) › clients (the
switch port or the access point they are on). Without UniFi - or for devices UniFi does not know - devices hang under
the OPNsense interface (LAN, IOT …) they were seen on. Every device carries what Looking Glass knows about it: name,
tags, risk score, open alerts, whether it is blocked or quarantined.

Settings › Maps & search: show offline devices, the label (name / address), the most clients to draw and a list of
devices to leave out.
"""
from __future__ import annotations

from typing import Any

from . import db
from .config import Settings
from .feature_config import device_matcher

OFFLINE = ("offline", "heartbeat missed", "isolated", "connection interrupted", "disconnected")


def tree(infra: list[dict[str, Any]], clients: list[dict[str, Any]], known: list[dict[str, Any]],
         show_offline: bool = False, max_clients: int = 400, hide=None) -> dict[str, Any]:
    """Pure: UniFi devices + UniFi clients + the devices table -> {root, counts}. Node: {id, kind, name, children…}."""
    hide = hide or (lambda *a, **k: False)
    by_mac = {d["mac"]: d for d in known if d.get("mac")}
    nodes: dict[str, dict[str, Any]] = {}
    root: dict[str, Any] = {"id": "internet", "kind": "internet", "name": "Internet", "children": []}
    counts = {"infra": 0, "clients": 0, "offline": 0, "hidden": 0, "cut": 0}

    def enrich(node: dict[str, Any], mac: str | None) -> dict[str, Any]:
        d = by_mac.get(mac or "") or {}
        for k in ("tags", "risk", "alerts", "worst", "blocked", "vendor", "device_type", "trusted"):
            if d.get(k) not in (None, [], 0, False, ""):
                node[k] = d[k]
        if d.get("hostname") and not node.get("name"):
            node["name"] = d["hostname"]
        return node

    # --- infrastructure
    for d in infra:
        mac = (d.get("mac") or "").lower()
        if not mac:
            continue
        nodes[mac] = enrich({"id": mac, "kind": d.get("kind") or "device", "name": d.get("name") or mac, "ip": d.get("ip"),
                             "model": d.get("model"), "online": str(d.get("state") or "").lower() not in OFFLINE,
                             "uplink": d.get("uplink_mac"), "uplink_port": d.get("uplink_port"), "mac": mac,
                             "infra": True, "children": []}, mac)
        counts["infra"] += 1
    for mac, n in nodes.items():
        parent = nodes.get(n.get("uplink") or "")
        if parent is not None and parent is not n and not _loops(nodes, mac):
            parent["children"].append(n)
        else:
            root["children"].append(n)
    # gateways first, so the picture starts at the firewall
    root["children"].sort(key=lambda n: (n["kind"] != "gateway", n["name"].lower()))

    # --- clients UniFi sees
    seen: set[str] = set()
    names = {n["name"]: n for n in nodes.values()}
    drawn = 0
    for c in sorted(clients, key=lambda c: str(c.get("alias") or c.get("hostname") or c.get("ip") or "")):
        mac = (c.get("mac") or "").lower()
        if not mac or mac in nodes:
            continue
        seen.add(mac)
        d = by_mac.get(mac) or {}
        if hide([c.get("ip")] if c.get("ip") else [], mac, d.get("tags")):
            counts["hidden"] += 1
            continue
        if drawn >= max_clients:
            counts["cut"] += 1
            continue
        parent = nodes.get(c.get("ap_mac") or "") or nodes.get(c.get("sw_mac") or "") or \
            names.get(c.get("ap") or c.get("switch") or "")
        node = enrich({"id": mac, "kind": "client", "mac": mac, "ip": c.get("ip"), "online": True,
                       "name": d.get("hostname") or c.get("alias") or c.get("hostname") or c.get("ip") or mac,
                       "wired": bool(c.get("wired")), "ssid": c.get("ssid"), "port": c.get("port"),
                       "signal": c.get("signal"), "network": c.get("network"), "guest": bool(c.get("guest"))}, mac)
        (parent["children"] if parent else _group(root, "unknown", "Uplink unknown")["children"]).append(node)
        drawn += 1
        counts["clients"] += 1

    # --- devices only Looking Glass knows (no UniFi, not on UniFi gear, or offline)
    for d in sorted(known, key=lambda d: str(d.get("hostname") or d.get("ip") or "")):
        mac = d.get("mac")
        if not mac or mac in nodes or mac in seen:
            continue
        online = bool(d.get("online"))
        if not online and not show_offline:
            counts["offline"] += 1
            continue
        if hide([d.get("ip")] if d.get("ip") else [], mac, d.get("tags")):
            counts["hidden"] += 1
            continue
        if drawn >= max_clients:
            counts["cut"] += 1
            continue
        iface = d.get("interface") or ("offline" if not online else "unknown")
        grp = _group(root, f"if:{iface}", iface if d.get("interface") else "Network unknown", kind="network")
        grp["children"].append(enrich({"id": mac, "kind": "client", "mac": mac, "ip": d.get("ip"), "online": online,
                                       "name": d.get("hostname") or d.get("ip") or mac,
                                       "wired": d.get("conn_type") == "wired" if d.get("conn_type") else None}, mac))
        drawn += 1
        counts["clients"] += 1
        if not online:
            counts["offline"] += 1
    return {"root": root, "counts": counts}


def _loops(nodes: dict[str, dict[str, Any]], start: str) -> bool:
    """Two mesh access points that name each other as uplink must not make the tree endless."""
    seen, cur = set(), start
    while cur in nodes:
        if cur in seen:
            return True
        seen.add(cur)
        cur = nodes[cur].get("uplink") or ""
    return False


def _group(root: dict[str, Any], gid: str, name: str, kind: str = "group") -> dict[str, Any]:
    for n in root["children"]:
        if n["id"] == gid:
            return n
    node = {"id": gid, "kind": kind, "name": name, "children": [], "online": True}
    root["children"].append(node)
    return node


async def build(s: Settings, show_offline: bool = False) -> dict[str, Any]:
    pool = db.pool()
    rows = await pool.fetch(
        "SELECT d.mac, host(d.ip) ip, d.hostname, d.vendor, d.interface, d.online, d.tags, d.trusted, d.device_type, "
        "d.conn_type, (SELECT round(r.score) FROM risk_scores r WHERE r.entity = host(d.ip)) risk, "
        "(SELECT count(*) FROM alerts a WHERE a.status = 'open' AND a.src_ip = d.ip) alerts, "
        "(SELECT max(array_position(ARRAY['info','low','medium','high','critical'], a.severity)) FROM alerts a "
        " WHERE a.status = 'open' AND a.src_ip = d.ip) worst, "
        "(SELECT b.kind FROM blocks b WHERE b.status = 'active' AND d.ip <<= b.ip LIMIT 1) blocked "
        "FROM devices d ORDER BY d.last_seen DESC LIMIT 5000")
    known = [dict(r) for r in rows]
    for k in known:
        k["risk"] = float(k["risk"]) if k["risk"] is not None else None
        k["worst"] = ["info", "low", "medium", "high", "critical"][k["worst"] - 1] if k["worst"] else None
    infra = [d for d in await db.get_snapshot("unifi:devices") or [] if isinstance(d, dict)] if s.unifi_enabled else []
    clients = [c for c in await db.get_snapshot("unifi:clients") or [] if isinstance(c, dict)] if s.unifi_enabled else []
    out = tree(infra, clients, known, show_offline, int(s.netmap_max_clients), device_matcher(s.netmap_hide))
    out.update(unifi=bool(infra), labels=s.netmap_labels, show_offline=show_offline, max_clients=int(s.netmap_max_clients))
    return db.jsonable(out)
