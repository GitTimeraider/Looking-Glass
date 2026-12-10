"""External exposure: what the internet sees of your public address, compared with what you meant to open.

An outside service is asked which ports are open on your address (Shodan InternetDB by default: free, no account, it
answers from scans Shodan made earlier - only your IP address is sent). Ports that are neither a port forward in
OPNsense nor on your own list raise an alert; so can the vulnerabilities the service derives from version banners.
Optionally Looking Glass tries the ports itself. Everything is a setting (Settings › External exposure): the service
URL and its JSON fields, where the address comes from, what is expected, the alert levels.
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
from typing import Any

import httpx

from . import db
from .config import Settings
from .feature_config import lines, parse_ports, port_in

log = logging.getLogger(__name__)


def dig(doc: Any, path: str) -> Any:
    """'data.ports' -> doc['data']['ports'] (None when missing)."""
    for part in [p for p in (path or "").split(".") if p]:
        if not isinstance(doc, dict):
            return None
        doc = doc.get(part)
    return doc


def public_ip(text: Any) -> str | None:
    try:
        addr = ipaddress.ip_address(str(text).strip().split("/")[0])
    except ValueError:
        return None
    return str(addr) if addr.is_global else None


def interface_addresses(snapshot: Any) -> list[str]:
    """Public addresses on the firewall's interfaces (OPNsense interface statistics snapshot)."""
    out = []
    for key, v in (snapshot or {}).items() if isinstance(snapshot, dict) else []:
        cands = [v.get("address") if isinstance(v, dict) else None, str(key).rsplit("/", 1)[-1]]
        for c in cands:
            ip = public_ip(c) if c else None
            if ip and ip not in out:
                out.append(ip)
    return out


def forward_ports(nat_rules: Any) -> list[tuple[int, int, str]]:
    """Destination ports of the enabled port forwards: (first, last, description)."""
    from .intel import PORT_NAMES, describe_rule
    out = []
    for r in nat_rules or []:
        if not isinstance(r, dict) or str(r.get("enabled", "1")) in ("0", "false") or str(r.get("disabled", "0")) in ("1", "true"):
            continue
        port = str(next((r[k] for k in ("destination_port", "destination.port", "dstport") if r.get(k) not in (None, "")), ""))
        lo, sep, hi = port.replace(":", "-").partition("-")

        def num(x: str) -> int | None:
            x = x.strip().lower()
            return int(x) if x.isdigit() else PORT_NAMES.get(x)
        first = num(lo) if lo else None
        last = num(hi) if sep else first
        if first is not None and last is not None:
            out.append((first, last, describe_rule(r)))
    return out


def judge(ports: list[int], forwards: list[tuple[int, int, str]], expected: tuple[set[int], list[tuple[int, int]]],
          use_forwards: bool) -> list[dict[str, Any]]:
    """Every open port with why it is (not) expected."""
    out = []
    for p in sorted(set(ports)):
        fwd = next((d for a, b, d in forwards if a <= p <= b), None) if use_forwards else None
        why = f"port forward: {fwd}" if fwd else "on your list of expected ports" if port_in(p, expected) else None
        out.append({"port": p, "expected": why is not None, "why": why})
    return out


class ExposureScan:
    def __init__(self, settings: Settings) -> None:
        self.s = settings

    async def addresses(self, client: httpx.AsyncClient) -> tuple[list[str], str | None]:
        s = self.s
        if s.extscan_ip_source == "manual":
            ips = [ip for ip in (public_ip(x) for x in lines(s.extscan_ips)) if ip]
            return ips, None if ips else "no public address under Settings › External exposure › Public addresses"
        if s.extscan_ip_source == "opnsense":
            ips = interface_addresses(await db.get_snapshot("interfaces"))
            if ips:
                return ips, None
        try:
            r = await client.get(s.extscan_ip_lookup_url.strip())
            r.raise_for_status()
            ip = public_ip(r.text)
            return ([ip], None) if ip else ([], f"the lookup service answered '{r.text[:60]}', not an address")
        except httpx.HTTPError as exc:
            return [], f"could not ask {s.extscan_ip_lookup_url} for your public address: {type(exc).__name__}: {exc}"[:300]

    async def probe(self, ip: str, ports: list[int]) -> list[int]:
        sem = asyncio.Semaphore(20)

        async def one(p: int) -> int | None:
            async with sem:
                try:
                    _, w = await asyncio.wait_for(asyncio.open_connection(ip, p), min(5.0, float(self.s.extscan_timeout)))
                    w.close()
                    return p
                except (OSError, asyncio.TimeoutError):
                    return None
        return sorted(p for p in await asyncio.gather(*(one(p) for p in ports[:500])) if p)

    async def run_once(self) -> dict[str, Any]:
        from .detections import close_alerts, raise_alert
        s, pool = self.s, db.pool()
        forwards = forward_ports(await db.get_snapshot("nat_rules"))
        expected = parse_ports(s.extscan_expected_ports)
        ignore_vulns = {v.upper() for v in lines(s.extscan_ignore_vulns)}
        active_ports: set[str] = set()
        active_vulns: set[str] = set()
        async with httpx.AsyncClient(timeout=float(s.extscan_timeout), follow_redirects=True,
                                     headers={"User-Agent": "looking-glass"}) as client:
            ips, err = await self.addresses(client)
            if err:
                await db.kv_set("extscan:status", {"error": err})
                return {"error": err}
            for ip in ips:
                error, ports, vulns, raw = None, [], [], None
                try:
                    r = await client.get(s.extscan_url.replace("{ip}", ip))
                    if r.status_code == 404:  # InternetDB: nothing known about this address = nothing seen open
                        raw = {}
                    else:
                        r.raise_for_status()
                        raw = r.json()
                    got = dig(raw, s.extscan_ports_key) or []
                    ports = sorted({int(p) for p in got if str(p).isdigit()}) if isinstance(got, list) else []
                    gv = dig(raw, s.extscan_vulns_key) if s.extscan_vulns_key.strip() else []
                    vulns = sorted({str(v).upper() for v in gv or []} - ignore_vulns) if isinstance(gv, list) else []
                except (httpx.HTTPError, ValueError) as exc:
                    error = f"{type(exc).__name__}: {exc}"[:300]
                probed: list[int] | None = None
                if s.extscan_probe:
                    extra = parse_ports(s.extscan_probe_ports)
                    want = sorted({p for a, b, _ in forwards for p in range(a, min(b, a + 50) + 1)} | extra[0] |
                                  {p for a, b in extra[1] for p in range(a, min(b, a + 200) + 1)})
                    probed = await self.probe(ip, want)
                seen = sorted(set(ports) | set(probed or []))
                verdict = judge(seen, forwards, expected, s.extscan_use_forwards)
                await pool.execute(
                    "INSERT INTO exposure_scans (ip, checked_at, error, ports, probed, vulns, raw) "
                    "VALUES ($1, now(), $2, $3, $4, $5, $6) ON CONFLICT (ip) DO UPDATE SET checked_at = now(), "
                    "error = EXCLUDED.error, ports = CASE WHEN EXCLUDED.error IS NULL THEN EXCLUDED.ports ELSE exposure_scans.ports END, "
                    "probed = EXCLUDED.probed, vulns = CASE WHEN EXCLUDED.error IS NULL THEN EXCLUDED.vulns ELSE exposure_scans.vulns END, "
                    "raw = coalesce(EXCLUDED.raw, exposure_scans.raw)",
                    ip, error, seen, {"probed": probed, "verdict": verdict}, vulns, raw)
                if error:
                    continue
                if s.extscan_alert_unexpected != "off":
                    for v in verdict:
                        if v["expected"]:
                            continue
                        fp = f"{ip}:{v['port']}"
                        active_ports.add(fp)
                        await raise_alert(
                            "exposure_port", s.extscan_alert_unexpected, f"Port {v['port']} is open to the internet on {ip}", fp,
                            f"An outside scan{' and Looking Glass itself' if probed and v['port'] in probed else ''} found port "
                            f"{v['port']} open on your public address, but no enabled port forward in OPNsense has it and it "
                            "is not on your list of expected ports.\n\nPossible causes: a service on the firewall itself (web "
                            "GUI, SSH, VPN) reachable from WAN, UPnP opened it, or a modem / router in front of OPNsense "
                            "answers. Shodan's data can be days old.\n\nMeant to be open? Add it under Settings › External "
                            "exposure › Other ports that are meant to be open.", data={"ip": ip, "port": v["port"]}, mode="max")
                if s.extscan_alert_vulns != "off" and vulns:
                    active_vulns.add(ip)
                    await raise_alert(
                        "exposure_vuln", s.extscan_alert_vulns,
                        f"{len(vulns)} known vulnerabilit{'y' if len(vulns) == 1 else 'ies'} visible from the internet on {ip}", ip,
                        ", ".join(vulns[:40]) + ("\n… and more" if len(vulns) > 40 else "") +
                        "\n\nDerived by the scan service from the version a service shows - an indication, not proof. Update "
                        "the service behind the open port, or ignore single ids under Settings › External exposure.",
                        data={"ip": ip, "vulns": vulns[:100]}, count=len(vulns), mode="max")
        for rule, active in (("exposure_port", active_ports), ("exposure_vuln", active_vulns)):
            gone = [x["fingerprint"] for x in await pool.fetch(
                "SELECT fingerprint FROM alerts WHERE rule = $1 AND status <> 'closed'", rule) if x["fingerprint"] not in active]
            if gone:
                await close_alerts(rule, gone, "no longer seen from outside, or now expected")
        await pool.execute("DELETE FROM exposure_scans WHERE NOT ip = ANY($1::text[])", ips)
        await db.kv_set("extscan:status", {"error": None, "addresses": ips})
        return {"addresses": len(ips), "unexpected": len(active_ports)}
