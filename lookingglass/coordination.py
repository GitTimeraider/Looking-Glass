"""Devices acting together, and attacks that move from one device to the next.

Every other rule looks at one address at a time. Modern intrusions rarely stay on one: a botnet infects several
devices that then call the same server, an intruder hops from the device he got into to the next one, a stolen
login is used to switch off what would have noticed. These rules tie what several devices (or several systems) did
into one alert.

* ``shared_destination`` - several devices raised threat alerts about the SAME remote address / listed domain.
* ``coordinated_activity`` - several devices started doing the same suspicious thing at the same time (scanning,
  password guessing, mining, touching traps): a worm or botnet spreading, not one odd device.
* ``coordinated_beaconing`` - a small group of devices checking in with one rarely used destination at the same
  rhythm. The plain beaconing rule skips destinations that more than two devices use ("a normal service") - which is
  exactly what three infected cameras look like.
* ``infection_spread`` - a device with signs of compromise connected to another internal device, which then started
  showing signs itself: patient zero and the next victim.
* ``internal_pivot`` - an internet address that attacked you got a connection in to a device, and that device then
  opened admin / file-sharing connections to internal hosts it never contacted before: the foothold is being used to
  move further in.
* ``compromised_login`` - a device that shows signs of compromise logs in to OPNsense / Unraid / UniFi / the VPN.
* ``defense_impairment`` - right after a suspicious login the same address changes the configuration, or a security
  service stops / the logs stop / something is opened to the internet (MITRE ATT&CK v18 "Defense Impairment").
* ``cross_system_login`` - one device inside failing logins on several different systems: trying a password around.

Only traffic that passes the firewall is seen (between VLANs / interfaces, not inside one subnet).

Settings › Coordinated attacks: on / off per rule, how many devices make a group, the time window, devices never
counted (your own scanner, monitoring, backup server). Per device: Devices › settings › Coordinated attack checks.
"""
from __future__ import annotations

import logging
import time
from datetime import timedelta
from typing import Any, Callable

from . import db
from .behavior import Matcher, device_limits, limit
from .config import Settings
from .crosslink import ATTACKER_SQL, OPENS_SQL
from .detections import (ALLOWED_ROW, COUNTS_SQL, LATERAL_PORTS, SECURITY_SERVICES, Rating, evidence, ignore_list,
                         ignored_domain, login_target, raise_alert, registered_domain, threat_signals, who)

log = logging.getLogger(__name__)

RULES = ("shared_destination", "coordinated_activity", "coordinated_beaconing", "infection_spread", "internal_pivot",
         "compromised_login", "defense_impairment", "cross_system_login")
# alerts about a device that are a sign it is compromised / misused (not policy noise, logins or system state)
SIGN_RULES = ["threat_intel_outbound", "dns_malicious_blocked", "dns_dga", "ids", "threat_feed", "malicious_tls",
              "crypto_mining", "dns_tunnel", "tor", "lateral_movement", "canary", "arp_spoofing", "port_scan", "host_sweep",
              "slow_scan", "password_spray", "brute_force", "honeypot", "proxy_callback", "beaconing", "proxyware",
              "oast_callback", "tunnel_service", "canary_user", "suspicious_outbound_port", "internal_pivot"]
# ... of those, the ones that at severity low / info only say "blocked / handled / may be nothing"
WEAK_WHEN_LOW = ["threat_intel_outbound", "ids", "beaconing", "suspicious_outbound_port", "tor"]
SIGN_SQL = (f"{COUNTS_SQL} AND src_ip IS NOT NULL AND rule = ANY($1::text[]) "
            "AND NOT (rule = ANY($2::text[]) AND severity IN ('low', 'info'))")
# alerts whose remote address says where a device called to
DESTINATION_RULES = ["threat_feed", "threat_intel_outbound", "beaconing", "suspicious_outbound_port", "proxy_callback",
                     "malicious_tls", "ids", "tor"]
# the same thing on several devices at once = an outbreak; rule -> what the devices do. STRONG: two devices are enough
# for high (nothing legitimate does it), the others are medium for two devices and high from three
GROUP_RULES = {"port_scan": "scanning ports", "host_sweep": "sweeping hosts", "slow_scan": "slowly scanning the network",
               "lateral_movement": "opening admin / file-sharing services on many hosts",
               "brute_force": "guessing passwords", "password_spray": "spraying passwords",
               "cross_system_login": "failing logins on several systems", "canary": "touching canary addresses",
               "canary_user": "trying decoy accounts", "honeypot": "touching honeypots", "dns_dga": "looking up random (DGA) domains",
               "dns_tunnel": "tunneling data through DNS", "crypto_mining": "contacting mining pools",
               "malicious_tls": "using a known malware TLS program", "proxyware": "running residential proxy software",
               "oast_callback": "calling out-of-band exploit test domains", "tunnel_service": "opening reverse tunnels",
               "arp_spoofing": "spoofing ARP"}
GROUP_STRONG = {"lateral_movement", "canary", "canary_user", "dns_tunnel", "crypto_mining", "malicious_tls", "oast_callback",
                "arp_spoofing", "honeypot"}
# alerts that make an internet address an attacker (next to what the web proxy side saw: crosslink.ATTACKER_SQL)
ATTACKER_RULES = ["web_attack", "ids", "brute_force", "password_spray", "crowdsec", "fail2ban", "honeypot",
                  "threat_intel_inbound", "success_after_failures", "admin_login", "login_new_location", "canary",
                  "distributed_brute_force", "exposed_service"]
# a login that should not have happened: what follows it from the same address is looked at
BAD_LOGIN_SQL = ("(rule IN ('success_after_failures', 'login_new_location', 'compromised_login', 'canary_user') "
                 " OR (rule = 'admin_login' AND severity IN ('high', 'critical')) "
                 " OR (rule = 'distributed_brute_force' AND severity = 'critical'))")
IMPAIR_RULES = ["service_stopped", "log_silence", "source_silence", "exposure_change"]
PIVOT_MINUTES = 60  # between the attacker's connection in and the device's connections to other internal hosts
PIVOT_NEW_DAYS = 7  # "never contacted before": not in this many days
IMPAIR_MINUTES = 60  # between the suspicious login and the change / stopped service
SAME_RHYTHM = 1.25  # check-in intervals of two devices this close (ratio) are the same program
NEW_DESTINATION_DAYS = 7


def _names(items: list[str], limit_: int = 6) -> str:
    return ", ".join(items[:limit_]) + (f" and {len(items) - limit_} more" if len(items) > limit_ else "")


class Coordination:
    def __init__(self, settings: Settings, internal: Callable[[Any], bool], crosslink: Any = None) -> None:
        self.s = settings
        self.internal = internal
        self.crosslink = crosslink
        self._limits: dict[str, dict[str, Any]] = {}
        self._skip = Matcher("")
        self._prepared = 0.0

    # ----------------------------------------------------------------- settings ---
    def on(self, rule: str) -> bool:
        if not getattr(self.s, "coord_enabled", True):
            return False
        return rule in {p.strip() for p in (getattr(self.s, "coord_rules", ", ".join(RULES)) or "").split(",")}

    @property
    def min_devices(self) -> int:
        return max(2, int(getattr(self.s, "coord_min_devices", 2) or 2))

    async def _prepare(self) -> None:
        """Exclusions, read at most every 30 s: Settings › Coordinated attacks › Never count, and devices with
        'Coordinated attack checks: off' on the Devices page."""
        if time.monotonic() - self._prepared < 30 and self._prepared:
            return
        self._limits = await device_limits()
        self._skip = Matcher(getattr(self.s, "coord_exclude", ""))
        self._prepared = time.monotonic()

    async def _devices(self, ips: list[str]) -> dict[str, dict[str, Any]]:
        if not ips:
            return {}
        rows = await db.pool().fetch(
            "SELECT host(x) ip, d.mac, d.vendor, d.hostname, d.first_seen FROM devices d, "
            "unnest(coalesce(d.ips, '{}'::inet[]) || d.ip) x WHERE x = ANY($1::inet[]) ORDER BY d.last_seen", ips)
        return {r["ip"]: dict(r) for r in rows}

    async def _counted(self, ips: list[str]) -> tuple[list[str], dict[str, dict[str, Any]]]:
        """The internal addresses of ``ips`` that count (not excluded), and what is known about them."""
        await self._prepare()
        ips = sorted({ip for ip in ips if ip and self.internal(ip)})
        devs = await self._devices(ips)
        out = [ip for ip in ips if limit(self._limits, (devs.get(ip) or {}).get("mac") or "", ip, "coordination", None) != "off"
               and not self._skip.match(ip, (devs.get(ip) or {}).get("mac"))]
        return out, devs

    @staticmethod
    def _label(ips: list[str], devs: dict[str, dict[str, Any]]) -> list[str]:
        return [who(ip, devs.get(ip)) for ip in ips]

    async def flagged(self, hours: int = 24, skip: tuple[str, ...] = ()) -> dict[str, dict[str, Any]]:
        """Internal devices with signs of compromise in open (or silent) alerts: ip -> rules, first, ids."""
        rules = [r for r in SIGN_RULES if r not in skip]
        rows = await db.pool().fetch(
            "SELECT host(src_ip) ip, array_agg(DISTINCT rule) rules, min(created_at) first, array_agg(id ORDER BY id) ids "
            f"FROM alerts WHERE {SIGN_SQL} AND last_seen > now() - make_interval(hours => $3) GROUP BY 1",
            rules, WEAK_WHEN_LOW, hours)
        keep, _ = await self._counted([r["ip"] for r in rows])
        return {r["ip"]: dict(r) for r in rows if r["ip"] in keep}

    # ------------------------------------------------------ 1. shared destination ---
    async def shared_destination(self) -> None:
        if not self.on("shared_destination"):
            return
        rows = await db.pool().fetch(
            "SELECT coalesce(host(dst_ip), data->>'indicator') dst, bool_or(dst_ip IS NOT NULL) is_ip, "
            "array_agg(DISTINCT host(src_ip)) srcs, array_agg(DISTINCT rule) rules, array_agg(id ORDER BY id) ids, "
            "min(created_at) first, max(last_seen) last, "
            "bool_and(coalesce((data->>'blocked')::boolean, false)) all_blocked "
            f"FROM alerts WHERE {SIGN_SQL} AND last_seen > now() - interval '24 hours' "
            "AND coalesce(host(dst_ip), data->>'indicator') IS NOT NULL GROUP BY 1 HAVING count(DISTINCT src_ip) >= 2",
            DESTINATION_RULES, [r for r in WEAK_WHEN_LOW if r != "threat_intel_outbound"])
        for r in rows:
            dst = r["dst"]
            if r["is_ip"] and self.internal(dst):
                continue
            srcs, devs = await self._counted(list(r["srcs"]))
            if len(srcs) < self.min_devices:
                continue
            rating = Rating("medium" if r["all_blocked"] else "high",
                            f"{len(srcs)} devices raised threat alerts about the same remote "
                            f"{'address' if r['is_ip'] else 'domain'} - one program on several devices (a botnet, the same "
                            "malware), not one stray click" + (" - everything was blocked" if r["all_blocked"] else ""))
            if len(srcs) >= 3 and not r["all_blocked"]:
                rating.up(f"{len(srcs)} devices")
            who_ = self._label(srcs, devs)
            await raise_alert(
                "shared_destination", rating, f"{len(srcs)} devices contacted the same suspicious destination {dst}",
                f"shared_dst:{dst}", dst_ip=dst if r["is_ip"] else None, count=len(srcs), mode="max",
                span=(r["first"], r["last"]), events={"ip": dst} if r["is_ip"] else {"q": dst},
                blocked=r["all_blocked"] and "every connection / lookup was blocked",
                data={"devices": srcs, "alerts": list(r["ids"])[:50], "rules": sorted(r["rules"])},
                description=f"{_names(who_)} each have an alert ({', '.join(sorted(r['rules']))}) about {dst} in the last "
                            "24 hours. Check what the devices have in common (the same app, firmware, a shared file) and "
                            "block the destination. Devices that belong together and do this on purpose: Settings › "
                            "Coordinated attacks › Never count these devices.")

    # ---------------------------------------------------- 2. the same thing at once ---
    async def coordinated_activity(self) -> None:
        if not self.on("coordinated_activity"):
            return
        window = max(5, int(getattr(self.s, "coord_window", 60) or 60))
        rows = await db.pool().fetch(
            "SELECT rule, array_agg(DISTINCT host(src_ip)) srcs, array_agg(id ORDER BY id) ids, min(created_at) first, "
            "max(last_seen) last, bool_and(coalesce((data->>'blocked')::boolean, false)) all_blocked "
            f"FROM alerts WHERE {COUNTS_SQL} AND src_ip IS NOT NULL AND rule = ANY($1::text[]) "
            "AND last_seen > now() - make_interval(mins => $2) GROUP BY 1 HAVING count(DISTINCT src_ip) >= 2",
            list(GROUP_RULES), window)
        for r in rows:
            srcs, devs = await self._counted(list(r["srcs"]))
            if len(srcs) < self.min_devices:
                continue
            rule, doing = r["rule"], GROUP_RULES[r["rule"]]
            strong = rule in GROUP_STRONG or len(srcs) >= 3
            rating = Rating("high" if strong else "medium",
                            f"{len(srcs)} devices inside are {doing} within the same {window} minutes - what a worm or a "
                            "botnet does when it spreads; one device doing it is an oddity, several at once is an outbreak")
            if not strong:
                rating.note("two devices: can also be two scanners / tools of yours running at the same time")
            await raise_alert(
                "coordinated_activity", rating, f"{len(srcs)} devices are {doing} at the same time",
                f"coord:{rule}", count=len(srcs), mode="max", span=(r["first"], r["last"]),
                events={"ip": srcs[0]}, blocked=r["all_blocked"] and "everything they tried was blocked",
                data={"devices": srcs, "alerts": list(r["ids"])[:50], "rule": rule},
                description=f"{_names(self._label(srcs, devs))} each have an open '{rule}' alert that was active in the "
                            f"last {window} minutes. Look at when it started on each device (Alerts page, rule {rule}): "
                            "the first one is where it came in. Isolate them (UniFi › Block, or a firewall rule). Tools "
                            "of yours that do this together: Settings › Coordinated attacks › Never count these devices.")

    # ----------------------------------------------------- 3. coordinated beaconing ---
    async def beacons(self, kind: str, rows: list[Any]) -> None:
        """``rows``: the regular check-ins the beaconing rule found (src_ip, dst, n, mean, sd, first, last), including
        the destinations it skips because several devices use them. ``kind``: 'dns' (dst = a domain) or 'conn'."""
        max_devices = int(getattr(self.s, "coord_beacon_max", 5) or 0)
        if not self.on("coordinated_beaconing") or not max_devices or not rows:
            return
        pool = db.pool()
        by_dst: dict[str, list[Any]] = {}
        for r in rows:
            by_dst.setdefault(r["dst"], []).append(r)
        ignore = ignore_list(self.s.dns_ignore_domains) + ignore_list(self.s.intel_allow)
        for dst, group in by_dst.items():
            if len(group) < self.min_devices or (ignore and (ignored_domain(dst, ignore) if kind == "dns" else dst in ignore)):
                continue
            srcs, devs = await self._counted([str(g["src_ip"]) for g in group])
            group = [g for g in group if str(g["src_ip"]) in srcs]
            if len(group) < self.min_devices:
                continue
            means = [float(g["mean"]) for g in group]
            if max(means) > SAME_RHYTHM * min(means):
                continue  # different rhythms: different programs that happen to use one service
            # how many devices use it at all: a destination half the network talks to is a normal service
            if kind == "dns":
                site = registered_domain(dst)
                users = await pool.fetchval(
                    "SELECT count(DISTINCT src_ip) FROM events WHERE source = 'unbound' AND ts > now() - interval '7 days' "
                    "AND (domain = $1 OR domain LIKE $2)", site, "%." + site.replace("%", "").replace("_", "\\_"))
                first_seen = await pool.fetchval("SELECT first_seen FROM seen_domains WHERE domain = $1", site)
                since = await db.kv_get("nod:since")
                history = bool(since) and time.time() - float(since) > NEW_DESTINATION_DAYS * 86400
            else:
                users = await pool.fetchval(
                    "SELECT count(DISTINCT src_ip) FROM events WHERE source = 'firewall' AND dst_ip = $1::inet "
                    "AND ts > now() - interval '7 days'", dst)
                first_seen = await pool.fetchval("SELECT min(ts) FROM events WHERE dst_ip = $1::inet", dst)
                oldest = await pool.fetchval("SELECT ts FROM events ORDER BY id LIMIT 1")  # how far back the log goes
                history = bool(oldest and first_seen) and (first_seen - oldest) > timedelta(days=1) and \
                    time.time() - oldest.timestamp() > NEW_DESTINATION_DAYS * 86400
            if (users or 0) > max(max_devices, len(group)):
                continue
            new = bool(history and first_seen and time.time() - first_seen.timestamp() < NEW_DESTINATION_DAYS * 86400)
            vendors = {(devs.get(ip) or {}).get("vendor") for ip in srcs} - {None, ""}
            mixed = len(vendors) >= 2
            signals: list[str] = []
            for ip in srcs[:10]:
                if sig := threat_signals(await evidence(ip, "coordinated_beaconing")):
                    signals.append(f"{ip}: {'; '.join(sig)}")
            if not (new or mixed or signals):
                continue  # devices of one make checking in with their maker's cloud
            mean = sum(means) / len(means)
            every = f"{round(mean / 60)} min" if mean >= 90 else f"{round(mean)} s"
            rating = Rating("low", f"{len(group)} devices check in with a destination hardly anything else uses, at the "
                                   f"same rhythm (every {every}) - how the members of a botnet look; also devices of one "
                                   "maker talking to its cloud")
            if mixed:
                rating.up(f"the devices are of different makes ({_names(sorted(vendors), 4)}) - not one vendor's cloud")
            if new:
                rating.up(f"the destination was first seen on your network less than {NEW_DESTINATION_DAYS} days ago")
            if signals:
                rating.up("other threat signs on these devices (" + " | ".join(signals[:3]) + ")")
            what = dst if kind == "dns" else f"address {dst}"
            await raise_alert(
                "coordinated_beaconing", rating, f"{len(group)} devices check in with {what} at the same rhythm (every {every})",
                f"coord_beacon:{dst}", dst_ip=dst if kind == "conn" else None, count=len(group), mode="max",
                span=(min(g["first"] for g in group), max(g["last"] for g in group)),
                events={"q": dst} if kind == "dns" else {"ip": dst},
                data={"devices": srcs, "every_s": round(mean), "users_7d": users},
                description=f"{_names(self._label(srcs, devs))} each contacted {what} at very regular intervals over the "
                            f"last 6 hours ({', '.join(str(g['n']) for g in group[:6])} times); {users} device(s) used it "
                            "in 7 days. A known service of these devices? Add it under Settings › Data & detection › DNS: "
                            "domains to ignore (or Threat intel & traps › Never flag for an address), or raise Settings › "
                            "Coordinated attacks › Shared check-ins.")

    # ------------------------------------------------------------ 4. infection spread ---
    async def infection_spread(self) -> None:
        if not self.on("infection_spread"):
            return
        flagged = await self.flagged()
        if len(flagged) < 2:
            return
        pool = db.pool()
        pairs = await pool.fetch(
            f"SELECT host(src_ip) a, host(dst_ip) b, min(ts) FILTER (WHERE {ALLOWED_ROW}) first, max(ts) last, "
            f"count(*) FILTER (WHERE {ALLOWED_ROW}) passed, "
            "array_agg(DISTINCT dst_port) FILTER (WHERE dst_port IS NOT NULL) ports "
            "FROM events WHERE source = 'firewall' AND ts > now() - interval '24 hours' AND src_ip = ANY($1::inet[]) "
            f"AND dst_ip = ANY($1::inet[]) AND src_ip <> dst_ip AND {OPENS_SQL} GROUP BY 1, 2", list(flagged))
        devs = await self._devices(list(flagged))
        for p in pairs:
            a, b = p["a"], p["b"]
            if not p["passed"] or not p["first"] or flagged[a]["first"] > flagged[b]["first"] + timedelta(minutes=30):
                continue  # nothing got through, or the "victim" showed signs first
            after = await pool.fetch(
                f"SELECT id, rule FROM alerts WHERE {SIGN_SQL} AND src_ip = $3::inet AND created_at >= $4 "
                "AND last_seen > now() - interval '24 hours' ORDER BY id", SIGN_RULES, WEAK_WHEN_LOW, b, p["first"])
            if not after:
                continue  # the second device already had its alerts before the contact
            b_rules = sorted({x["rule"] for x in after})
            same = sorted(set(b_rules) & set(flagged[a]["rules"]))
            rating = Rating("high", f"{a} showed signs of compromise and connected to {b}, which started showing signs "
                                    "afterwards - how an infection or an intruder moves from one device to the next",
                            sticky=True)
            if same:
                rating.up(f"both devices now show the same sign ({', '.join(same)})")
            ports = sorted(x for x in (p["ports"] or []) if x is not None)
            svc = ", ".join(f"{x}{' (' + LATERAL_PORTS[x] + ')' if x in LATERAL_PORTS else ''}" for x in ports[:8]) or "?"
            await raise_alert(
                "infection_spread", rating, f"Possible spread: {who(a, devs.get(a))} → {who(b, devs.get(b))}",
                f"spread:{a}:{b}", src_ip=a, dst_ip=b, count=p["passed"], mode="max", span=(p["first"], p["last"]),
                events={"src": a, "dst": b},
                data={"from": a, "to": b, "from_alerts": list(flagged[a]["ids"])[:20], "to_alerts": [x["id"] for x in after][:20]},
                description=f"{a} (alerts: {', '.join(sorted(flagged[a]['rules']))}) opened {p['passed']} allowed "
                            f"connection(s) to {b} on port {svc}; after the first one {b} raised: {', '.join(b_rules)}. "
                            "Isolate both, start with the first device, and check what was copied or started on the "
                            "second (shares, SSH / RDP sessions, scheduled jobs). Only traffic that passes the firewall "
                            "(between VLANs) is seen, so the real path can be longer.")

    # ---------------------------------------------------------------- 5. internal pivot ---
    async def internal_pivot(self) -> None:
        if not self.on("internal_pivot"):
            return
        pool = db.pool()
        rows = await pool.fetch(
            f"SELECT host(src_ip) h, host(dst_ip) d, dst_port port, min(ts) first, max(ts) last, count(*) n, "
            f"count(*) FILTER (WHERE {ALLOWED_ROW}) passed FROM events WHERE source = 'firewall' "
            "AND ts > now() - interval '30 minutes' AND dst_port = ANY($1::int[]) AND src_ip IS NOT NULL "
            f"AND dst_ip IS NOT NULL AND src_ip <> dst_ip AND {OPENS_SQL} GROUP BY 1, 2, 3", list(LATERAL_PORTS))
        rows = [r for r in rows if self.internal(r["h"]) and self.internal(r["d"])]
        hosts, devs = await self._counted([r["h"] for r in rows])
        for h in hosts:
            mine = [r for r in rows if r["h"] == h]
            start = min(r["first"] for r in mine)
            inbound = await pool.fetch(
                "SELECT host(src_ip) x, min(ts) first, max(ts) last, array_agg(DISTINCT dst_port) ports FROM events "
                "WHERE source = 'firewall' AND action = 'pass' AND dst_ip = $1::inet AND src_ip IS NOT NULL "
                "AND ts BETWEEN $2::timestamptz - make_interval(mins => $3) AND $4::timestamptz GROUP BY 1 LIMIT 2000",
                h, start, PIVOT_MINUTES, max(r["last"] for r in mine))
            inbound = {r["x"]: r for r in inbound if not self.internal(r["x"])}
            if not inbound:
                continue
            bad: dict[str, list[str]] = {}
            through = 0
            if self.crosslink is not None:
                for ip, a in (await self.crosslink.attackers(list(inbound), ATTACKER_SQL)).items():
                    bad[ip] = list(a["whys"][:4])
                    through += a["through"] or 0
            for r in await pool.fetch(
                    "SELECT host(src_ip) ip, array_agg(DISTINCT rule) rules FROM alerts WHERE src_ip = ANY($1::inet[]) "
                    "AND rule = ANY($2::text[]) AND last_seen > now() - interval '24 hours' GROUP BY 1",
                    list(inbound), ATTACKER_RULES):
                bad.setdefault(r["ip"], []).extend(f"alert: {x}" for x in sorted(r["rules"]))
            for x, whys in bad.items():
                came = inbound[x]["first"]
                fresh = []
                for r in mine:
                    if r["last"] < came:
                        continue  # before the attacker's connection
                    if await pool.fetchval(
                            "SELECT 1 FROM events WHERE source = 'firewall' AND src_ip = $1::inet AND dst_ip = $2::inet "
                            "AND dst_port = $3 AND ts < $4::timestamptz AND ts > $4::timestamptz - make_interval(days => $5) "
                            "LIMIT 1", h, r["d"], r["port"], came, PIVOT_NEW_DAYS):
                        continue  # the device talks to that host on that port anyway (backup, management)
                    fresh.append(r)
                if not fresh:
                    continue
                passed = sum(r["passed"] for r in fresh)
                targets = sorted({r["d"] for r in fresh})
                services = ", ".join(sorted({LATERAL_PORTS[r["port"]] for r in fresh}))
                rating = Rating("high", f"{x} attacked you ({'; '.join(whys[:3])}) and got a connection in to {h}; within "
                                        f"{PIVOT_MINUTES} minutes {h} opened {services} to internal host(s) it had not "
                                        f"contacted in {PIVOT_NEW_DAYS} days - a foothold being used to move further in",
                                sticky=True)
                if passed:
                    rating.up(f"{passed} of those internal connections were ALLOWED")
                if through:
                    rating.note(f"{through} attack request(s) got a successful answer from the web proxy")
                await raise_alert(
                    "internal_pivot", rating,
                    f"Possible pivot: {x} → {who(h, devs.get(h))} → {len(targets)} internal host(s) ({services})",
                    f"pivot:{h}:{x}", src_ip=h, dst_ip=x, count=sum(r["n"] for r in fresh), mode="max",
                    span=(came, max(r["last"] for r in fresh)), events={"ip": h},
                    blocked=not passed and "the firewall blocked the internal connections",
                    data={"attacker": x, "via": h, "targets": targets[:20], "attack": whys[:10]},
                    description=f"{x} connected in to {h} (port {', '.join(str(p) for p in sorted(inbound[x]['ports'] or [])[:6])}); "
                                f"then {h} opened {services} to {_names(targets)} ({passed} allowed) - new for this "
                                "device. Check the service on that device the attacker reached (its log, new processes), "
                                "block the address (Blocked addresses) and check the internal hosts it went on to. A "
                                "server that does this by design: Settings › Coordinated attacks › Never count.")

    # ------------------------------------------------------------ 6. compromised login ---
    async def compromised_login(self, last: int, current: int) -> None:
        if not self.on("compromised_login") or current <= last:
            return
        rows = await db.pool().fetch(
            "SELECT host(src_ip) ip, username, source, host, program, count(*) n, min(ts) first, max(ts) last FROM events "
            "WHERE id > $1 AND id <= $2 AND action = 'login_success' AND src_ip IS NOT NULL GROUP BY 1, 2, 3, 4, 5",
            last, current)
        rows = [r for r in rows if self.internal(r["ip"])]
        if not rows:
            return
        # guessing passwords and then logging in has its own alert (success_after_failures)
        flagged = await self.flagged(skip=("brute_force", "password_spray", "canary_user"))
        for r in rows:
            f = flagged.get(r["ip"])
            if not f or f["first"] > r["last"] + timedelta(minutes=30):
                continue  # clean when it logged in (an alert can trail its events by a few minutes)
            target = login_target(r["source"], r["host"], [r["program"]])
            rules = sorted(f["rules"])
            rating = Rating("high", f"the device shows signs of compromise ({', '.join(rules)}) and logged in to {target} "
                                    "- whoever controls it may now control that system too", sticky=True)
            if len(rules) >= 3:
                rating.up(f"{len(rules)} different signs on the device")
            await raise_alert(
                "compromised_login", rating,
                f"Login to {target} as '{r['username']}' from {r['ip']}, a device with signs of compromise",
                f"comp_login:{r['ip']}:{r['host'] or r['source']}:{r['username']}", src_ip=r["ip"], count=r["n"],
                span=(r["first"], r["last"]), events={"ip": r["ip"], "action": "login_success"},
                data={"alerts": list(f["ids"])[:20], "target": target},
                description=f"{r['ip']} has open alerts ({', '.join(rules)}) and logged in to {target} as "
                            f"'{r['username']}'. If you are not sure the device is clean: change that password from "
                            "another device, end the sessions and check what was changed (Events: config changes).")

    # ----------------------------------------------------------- 7. defense impairment ---
    async def defense_impairment(self) -> None:
        if not self.on("defense_impairment"):
            return
        pool = db.pool()
        logins = await pool.fetch(
            "SELECT id, rule, title, host(src_ip) ip, created_at FROM alerts WHERE src_ip IS NOT NULL "
            f"AND status <> 'closed' AND {BAD_LOGIN_SQL} AND created_at > now() - make_interval(mins => $1) ORDER BY id",
            IMPAIR_MINUTES + 60)
        seen: set[str] = set()
        for a in logins:
            ip = a["ip"]
            if ip in seen:
                continue
            start = a["created_at"] - timedelta(minutes=15)  # the login is a little older than its alert
            changes = await pool.fetch(
                "SELECT ts, coalesce(data->'config'->>'label', data->'config'->>'area', left(message, 80)) part, host, username "
                "FROM events WHERE action = 'config_change' AND src_ip = $1::inet AND ts BETWEEN $2 AND $3 ORDER BY ts LIMIT 50",
                ip, start, a["created_at"] + timedelta(minutes=IMPAIR_MINUTES))
            side = await pool.fetch(
                "SELECT id, rule, title, fingerprint FROM alerts WHERE rule = ANY($1::text[]) AND created_at BETWEEN $2 AND $3 "
                "ORDER BY id", IMPAIR_RULES, a["created_at"] - timedelta(minutes=5),
                a["created_at"] + timedelta(minutes=IMPAIR_MINUTES))
            # a stopped service only when it is one that protects or watches (Suricata, CrowdSec, syslog ...)
            side = [x for x in side if x["rule"] != "service_stopped"
                    or any(svc in (x["fingerprint"] or "").lower() for svc in SECURITY_SERVICES)]
            if not changes and not side:
                continue
            seen.add(ip)
            inside = self.internal(ip)
            rating = Rating("high" if inside else "critical",
                            f"a suspicious login ({a['rule']} #{a['id']}) " + ("from inside" if inside else "from the INTERNET")
                            + " was followed within the hour by changes that weaken or blind your defences - what an "
                            "intruder does first: open a way back in, stop what would notice", sticky=True)
            parts = list(dict.fromkeys(c["part"] for c in changes if c["part"]))
            if changes and side:
                rating.up("configuration changes AND a stopped service / silent logs / new exposure") if inside else \
                    rating.note("configuration changes and a stopped service / silent logs / new exposure")
            what = []
            if changes:
                what.append(f"{len(changes)} configuration change(s) from this address"
                            + (f" ({_names(parts, 5)})" if parts else ""))
            what += [f"{x['title']} (#{x['id']})" for x in side[:5]]
            await raise_alert(
                "defense_impairment", rating, f"Suspicious login from {ip}, then: " + "; ".join(what)[:300],
                f"impair:{ip}", src_ip=ip, count=len(changes) + len(side), mode="max",
                events={"ip": ip, "action": "login_success,config_change"},
                data={"login_alert": a["id"], "alerts": [x["id"] for x in side][:20], "changed": parts[:20]},
                description=f"{a['title']} (alert #{a['id']}). Within {IMPAIR_MINUTES} minutes: " + "; ".join(what) + ". "
                            "If this was not you: OPNsense › System › Configuration › History shows and reverts every "
                            "change; change the password, end the sessions, check for new users, API keys, port "
                            "forwards and VPN peers.")

    # ----------------------------------------------------------- 8. cross-system logins ---
    async def cross_system_login(self) -> None:
        if not self.on("cross_system_login"):
            return
        rows = await db.pool().fetch(
            "SELECT host(src_ip) ip, coalesce(nullif(host, ''), source) system, count(*) n, "
            "array_agg(DISTINCT username) FILTER (WHERE username IS NOT NULL AND username <> '') users "
            "FROM events WHERE action = 'login_failed' AND ts > now() - interval '1 hour' AND src_ip IS NOT NULL "
            "GROUP BY 1, 2 HAVING count(*) >= 2")
        per: dict[str, list[Any]] = {}
        for r in rows:
            per.setdefault(r["ip"], []).append(r)
        keep, devs = await self._counted([ip for ip, v in per.items() if len(v) >= 2])
        for ip in keep:
            systems = sorted(per[ip], key=lambda r: -r["n"])
            hits = sum(r["n"] for r in systems)
            users = sorted({u for r in systems for u in (r["users"] or [])})
            rating = Rating("medium", f"failed logins on {len(systems)} different systems from one device inside - trying "
                                      "a password around (malware or an intruder with a found password), or you "
                                      "mistyping in two places")
            if len(systems) >= 3:
                rating.up(f"{len(systems)} systems")
            ev = await evidence(ip, "cross_system_login")
            if sig := threat_signals(ev):
                rating.up("also seen by other sources in the last 24h (" + "; ".join(sig) + ")")
            await raise_alert(
                "cross_system_login", rating,
                f"{ip} failed logins on {len(systems)} systems ({_names([r['system'] for r in systems], 4)})",
                f"xlogin:{ip}", src_ip=ip, count=hits, mode="max", events={"ip": ip, "action": "login_failed"},
                data={"systems": [r["system"] for r in systems]},
                description=f"{hits} failed logins in 1 hour: " + ", ".join(f"{r['system']} {r['n']}×" for r in systems[:8])
                            + (f". Usernames: {_names(users, 10)}" if users else "") + ". Your own device and typos? Close "
                            "it as false positive. Otherwise check the device and change the passwords it tried.")

    # ---------------------------------------------------------------------- run ---
    async def run(self) -> None:
        """The rules that read alerts and recent events (no watermark): cheap, every detection run."""
        for rule in (self.shared_destination, self.coordinated_activity, self.infection_spread, self.internal_pivot,
                     self.defense_impairment, self.cross_system_login):
            try:
                await rule()
            except Exception:  # noqa: BLE001 - one rule must not stop the others
                log.exception("coordination rule %s failed", rule.__name__)
