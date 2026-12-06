"""Risky services: legitimate internet services that intruders and unwanted software use because they pass every
blocklist. None of them is on a threat feed - the name of the service is the sign.

* ``proxyware`` - residential proxy networks and "share your bandwidth" SDKs (IPIDEA, Honeygain, EarnApp, Grass ...).
  Cheap TV boxes, picture frames and free apps carry them; strangers then surf through your connection, and botnets
  such as Kimwolf (2026) come IN through them to attack the other devices on the network.
* ``tunnel_service`` - reverse tunnels (TryCloudflare, ngrok, dev tunnels, localhost.run ...): a device publishes
  something of your network on the internet, past the firewall. Used by malware loaders and for remote access.
* ``oast_callback`` - out-of-band test domains (interact.sh / oast.*, Burp Collaborator, dnslog ...): an exploit
  attempt that worked makes the target look up such a name. Nothing else uses them.
* ``exfil_service`` - paste sites, anonymous file drops, webhook catchers and bot APIs (api.telegram.org ...): where
  info stealers send what they took and where malware fetches its orders.
* ``remote_access_tool`` - remote desktop / RMM tools (AnyDesk, TeamViewer, ScreenConnect, RustDesk ...): the payload of
  choice of support scams and ransomware crews when you did not install them yourself.
* ``doh_bypass`` - DNS over HTTPS / QUIC to public resolvers: lookups that pass your own resolver, its blocklists and
  the DNS log. Browsers can do it, and so does malware that hides its control server (Dohdoor, 2026).

Seen in DNS lookups (Unbound) and TLS server names (Suricata); DoH also in connections to the resolvers' own addresses
on port 443. Settings › Threat intel & traps: which kinds, devices that may, domains to skip, your own additions. Per
device: Devices › settings › Risky services (alert / silent / off).
"""
from __future__ import annotations

import logging
from typing import Any, Callable

from . import db
from .behavior import Matcher, device_limits, limit
from .config import Settings
from .detections import (ALLOWED_AGG, FW_BLOCKED_AGG, FW_RULE_AGG, Rating, corroborate, evidence, ignore_list,
                         ignored_domain, raise_alert, verdict, was_blocked)

log = logging.getLogger(__name__)

# kind -> (rule, label, base severity, why, what to do)
KINDS: dict[str, dict[str, str]] = {
    "proxyware": {
        "rule": "proxyware", "label": "Residential proxy / bandwidth sharing", "severity": "medium",
        "why": "the device takes part in a residential proxy network: strangers use your internet connection (their "
               "traffic looks like yours), and botnets come in through such proxies to attack other devices at home",
        "fix": "Find the app or the device firmware that carries it (free VPN / TV / earn-money apps, cheap Android TV "
               "boxes) and remove it; keep such devices on their own VLAN."},
    "tunnels": {
        "rule": "tunnel_service", "label": "Reverse tunnel", "severity": "medium",
        "why": "a reverse tunnel publishes something inside your network on the internet, past the firewall and its "
               "port forwards - used by developers, and by malware and intruders for a way back in",
        "fix": "Is it yours (cloudflared, ngrok, VS Code dev tunnels)? Otherwise check which program on the device "
               "started it."},
    "oast": {
        "rule": "oast_callback", "label": "Out-of-band exploit test", "severity": "high",
        "why": "only security scanners and exploits use these names: a device looking one up means an exploit "
               "attempt against it (or through it) WORKED far enough to make it call out",
        "fix": "Check what the device ran or received right before (web requests to it, a file that was opened) and "
               "update the software that answered."},
    "exfil": {
        "rule": "exfil_service", "label": "Paste site / file drop / bot API", "severity": "low",
        "why": "paste sites, anonymous file drops, webhook catchers and bot APIs are where info stealers send what "
               "they took and where malware fetches orders - also used by scripts and home automation",
        "fix": "A script or automation of yours (a Telegram bot, a paste from the command line)? Otherwise check the "
               "device."},
    "remote_access": {
        "rule": "remote_access_tool", "label": "Remote access tool", "severity": "low",
        "why": "a remote desktop / remote management tool gives someone outside full control of the device - fine "
               "when you installed it, the usual payload of support scams and ransomware crews when not",
        "fix": "Did you (or your IT support) install it? Otherwise disconnect the device and remove the tool."},
    "doh": {
        "rule": "doh_bypass", "label": "Encrypted DNS (DoH / DoQ)", "severity": "low",
        "why": "DNS over HTTPS / QUIC passes your own resolver, its blocklists and the DNS log - a browser setting, "
               "and how newer malware hides which control server it looks up",
        "fix": "Browsers: switch 'secure DNS' off (or let Unbound answer use-application-dns.net with NXDOMAIN); to "
               "block it, a firewall rule for the public resolvers' addresses on port 443."},
}
RULES = {k["rule"] for k in KINDS.values()}

# Built-in names (the domain and everything under it). Kept to names that say what they are: a general site that
# is merely also abused (github.com, discord.com, drive.google.com) is not here.
SERVICES: dict[str, dict[str, tuple[str, ...]]] = {
    "proxyware": {
        "IPIDEA": ("ipidea.io", "ipidea.net", "ipidea.com"), "922 Proxy": ("922proxy.com", "922s5.com"),
        "LunaProxy": ("lunaproxy.com",), "PIA S5 Proxy": ("piaproxy.com", "piaproxy.net"),
        "ABCProxy": ("abcproxy.com",), "360Proxy": ("360proxy.com",), "PyProxy": ("pyproxy.com",),
        "Plainproxies": ("plainproxies.com",), "Honeygain": ("honeygain.com", "honeygain.app"),
        "EarnApp / Bright Data": ("earnapp.com", "brdtnet.com", "luminati.io", "lum-superproxy.io", "luminatinet.com",
                                  "brightsdk.com", "bright-sdk.com"),
        "Pawns / IPRoyal": ("pawns.app", "iproyal.com"), "PacketStream": ("packetstream.io",),
        "Peer2Profit": ("peer2profit.com", "peer2profit.net", "peer2profit.app"), "Repocket": ("repocket.co", "repocket.com"),
        "Traffmonetizer": ("traffmonetizer.com",), "ProxyRack": ("proxyrack.com", "proxyrack.net"),
        "EarnFM": ("earn.fm",), "Bitping": ("bitping.com",), "Grass": ("getgrass.io", "wynd.network"),
        "Nodepay": ("nodepay.ai", "nodepay.org"), "Mysterium": ("mysterium.network", "mysterium.cloud"),
        "Infatica": ("infatica.io",), "ProxyLite": ("proxylite.ru",), "SpeedShare": ("speedshare.app",),
        "Packetshare": ("packetshare.io",), "Proxybase": ("proxybase.org",), "Castar SDK": ("castarsdk.com",),
        "Hola": ("hola.org", "holacdn.com"),
    },
    "tunnels": {
        "Cloudflare Tunnel": ("trycloudflare.com", "argotunnel.com", "cftunnel.com"),
        "ngrok": ("ngrok.io", "ngrok.com", "ngrok.app", "ngrok.dev", "ngrok-free.app", "ngrok-free.dev",
                  "ngrok.pizza", "ngrok-agent.com"),
        "Microsoft dev tunnels": ("devtunnels.ms", "tunnels.api.visualstudio.com"),
        "localhost.run": ("localhost.run", "lhr.life", "lhr.rocks"), "localtunnel": ("loca.lt", "localtunnel.me"),
        "Serveo": ("serveo.net",), "Pinggy": ("pinggy.io", "pinggy.link", "pinggy-free.link"),
        "bore": ("bore.pub",), "portmap.io": ("portmap.io", "portmap.host"), "playit.gg": ("playit.gg", "ply.gg"),
        "zrok": ("zrok.io",), "PageKite": ("pagekite.me", "pagekite.net"), "Telebit": ("telebit.io", "telebit.cloud"),
        "Tunnelmole": ("tunnelmole.net", "tunnelmole.com"), "LocalXpose": ("loclx.io", "localxpose.io"),
        "Expose": ("sharedwithexpose.com",), "Packetriot": ("pktriot.net",),
        "frp public servers": ("freefrp.net", "natfrp.com"), "Chisel / jprq": ("jprq.io", "jprq.live"),
    },
    "oast": {
        "interactsh": ("interact.sh", "oast.pro", "oast.live", "oast.site", "oast.online", "oast.fun", "oast.me",
                       "oast.today"),
        "Burp Collaborator": ("burpcollaborator.net", "oastify.com"),
        "dnslog": ("dnslog.cn", "dnslog.org", "dnslog.store", "ceye.io", "eyes.sh", "dig.pm", "bxss.me",
                   "requestrepo.com", "dnsbin.zhack.ca", "log4shell.tools"),
        "XSS Hunter": ("xss.ht", "xss.report"),
    },
    "exfil": {
        "Telegram bot API": ("api.telegram.org",),
        "webhook catcher": ("webhook.site", "requestbin.com", "requestbin.net", "pipedream.net", "beeceptor.com",
                            "requestcatcher.com", "hookbin.com", "smee.io", "webhook.cool", "ptsv2.com", "ptsv3.com"),
        "paste site": ("pastebin.com", "pastebin.pl", "paste.ee", "hastebin.com", "ghostbin.co", "rentry.co",
                       "rentry.org", "paste.rs", "dpaste.com", "dpaste.org", "termbin.com", "ix.io", "sprunge.us",
                       "pastes.io", "privatebin.net", "controlc.com", "justpaste.it", "0bin.net", "paste.c-net.org"),
        "anonymous file drop": ("transfer.sh", "file.io", "gofile.io", "anonfiles.com", "catbox.moe", "litterbox.catbox.moe",
                                "0x0.st", "temp.sh", "bashupload.com", "oshi.at", "pixeldrain.com", "tmpfiles.org",
                                "uguu.se", "filebin.net", "send.vis.ee", "bayfiles.com", "easyupload.io", "x0.at",
                                "qu.ax", "fex.net", "ufile.io"),
        "MEGA": ("mega.nz", "mega.co.nz", "mega.io"),
        "public IP check": ("ip-api.com", "api.ipify.org", "ipinfo.io", "icanhazip.com", "ifconfig.me", "checkip.amazonaws.com",
                            "myexternalip.com", "ipecho.net", "wtfismyip.com", "api.myip.com", "ident.me", "seeip.org",
                            "ip.sb", "ifconfig.co", "ipwho.is", "geoplugin.net"),
    },
    "remote_access": {
        "AnyDesk": ("anydesk.com",), "TeamViewer": ("teamviewer.com",), "RustDesk": ("rustdesk.com",),
        "ScreenConnect": ("screenconnect.com", "connectwise.com"), "Splashtop": ("splashtop.com", "splashtop.eu"),
        "Atera": ("atera.com", "atera-agent-heartbeat.servicebus.windows.net"), "NetSupport": ("netsupportsoftware.com",),
        "MeshCentral": ("meshcentral.com",), "Remote Utilities": ("remoteutilities.com", "rmansys.ru"),
        "LogMeIn / GoTo": ("logmein.com", "logmeinrescue.com", "gotoassist.com", "goto.com", "getgo.com"),
        "Zoho Assist": ("zohoassist.com", "assist.zoho.com"), "SimpleHelp": ("simple-help.com",),
        "Action1": ("action1.com",), "NinjaOne": ("ninjarmm.com", "ninjaone.com"), "Level": ("level.io",),
        "PDQ Connect": ("pdq.com",), "N-able": ("n-able.com", "remote.management"), "Syncro": ("syncromsp.com", "kabuto.io"),
        "FleetDeck": ("fleetdeck.io",), "TacticalRMM": ("tacticalrmm.com", "amidaware.com"), "DWService": ("dwservice.net",),
        "HopToDesk": ("hoptodesk.com",), "Supremo": ("supremocontrol.com", "nanosystems.it"), "UltraViewer": ("ultraviewer.net",),
        "AeroAdmin": ("aeroadmin.com",), "Ammyy Admin": ("ammyy.com",), "ISL Online": ("islonline.com", "islonline.net"),
        "Parsec": ("parsec.app", "parsecgaming.com"), "Chrome Remote Desktop": ("remotedesktop.google.com", "remotedesktop-pa.googleapis.com"),
        "Getscreen": ("getscreen.me",), "Iperius Remote": ("iperiusremote.com",), "TightVNC cloud / RealVNC": ("realvnc.com",),
    },
    "doh": {
        "Cloudflare": ("cloudflare-dns.com", "one.one.one.one", "dns.cloudflare.com"),
        "Google": ("dns.google", "dns.google.com", "dns64.dns.google"),
        "Quad9": ("dns.quad9.net", "dns9.quad9.net", "dns10.quad9.net", "dns11.quad9.net"),
        "OpenDNS": ("doh.opendns.com", "doh.familyshield.opendns.com", "doh.umbrella.com"),
        "NextDNS": ("dns.nextdns.io", "doh3.dns.nextdns.io", "doh.nextdns.io"),
        "AdGuard": ("dns.adguard.com", "dns.adguard-dns.com", "dns-unfiltered.adguard.com", "unfiltered.adguard-dns.com",
                    "family.adguard-dns.com", "d.adguard-dns.com"),
        "Mullvad": ("dns.mullvad.net", "doh.mullvad.net", "adblock.dns.mullvad.net", "base.dns.mullvad.net"),
        "CleanBrowsing": ("doh.cleanbrowsing.org",), "ControlD": ("freedns.controld.com", "dns.controld.com"),
        "DNS.SB": ("doh.dns.sb", "doh.sb"), "Applied Privacy": ("doh.applied-privacy.net",),
        "LibreDNS": ("doh.libredns.gr",), "AliDNS": ("dns.alidns.com",), "DNSPod": ("doh.pub", "dns.pub"),
        "Yandex": ("common.dot.dns.yandex.net", "secure.dot.dns.yandex.net"), "dns0.eu": ("dns0.eu", "zero.dns0.eu"),
        "Wikimedia": ("wikimedia-dns.org",), "360": ("doh.360.cn",), "Switch": ("dns.switch.ch",),
        "DNS4EU": ("joindns4.eu",), "Canadian Shield": ("canadianshield.cira.ca",), "RethinkDNS": ("rethinkdns.com",),
        "Njalla": ("dns.njal.la",), "Digitale Gesellschaft": ("dns.digitale-gesellschaft.ch",),
        "Firefox / Chrome built-ins": ("mozilla.cloudflare-dns.com", "chrome.cloudflare-dns.com", "doh.xfinity.com",
                                       "private.canadianshield.cira.ca"),
    },
}
# the resolvers' own addresses: a device that connects to one of them on port 443 (TCP = DoH, UDP = DoH3) or 853 over
# UDP (DNS over QUIC) uses encrypted DNS without ever looking up the resolver's name
DOH_ADDRESSES: dict[str, str] = {
    **{ip: "Cloudflare" for ip in ("1.1.1.1", "1.0.0.1", "1.1.1.2", "1.0.0.2", "1.1.1.3", "1.0.0.3",
                                   "2606:4700:4700::1111", "2606:4700:4700::1001")},
    **{ip: "Google" for ip in ("8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844")},
    **{ip: "Quad9" for ip in ("9.9.9.9", "149.112.112.112", "9.9.9.10", "9.9.9.11", "2620:fe::fe", "2620:fe::9")},
    **{ip: "OpenDNS" for ip in ("208.67.222.222", "208.67.220.220", "208.67.222.123", "208.67.220.123")},
    **{ip: "AdGuard" for ip in ("94.140.14.14", "94.140.15.15", "94.140.14.140", "94.140.14.141")},
    **{ip: "Mullvad" for ip in ("194.242.2.2", "194.242.2.3", "194.242.2.4")},
    **{ip: "CleanBrowsing" for ip in ("185.228.168.9", "185.228.169.9", "185.228.168.168")},
    **{ip: "ControlD" for ip in ("76.76.2.0", "76.76.10.0")},
    **{ip: "DNS.SB" for ip in ("185.222.222.222", "45.11.45.11")},
    **{ip: "AliDNS" for ip in ("223.5.5.5", "223.6.6.6")},
    **{ip: "dns0.eu" for ip in ("193.110.81.0", "185.253.5.0")},
}
KIND_NAMES = tuple(KINDS)
# kinds where the listed name is also the vendor's website: opening www.teamviewer.com or ngrok.com in a browser is not
# using the tool - its own traffic goes to other host names under it (router7.teamviewer.com, tunnel.eu.ngrok.com)
WEBSITE_KINDS = {"proxyware", "tunnels", "remote_access"}


def website_visit(domain: str, listed: str) -> bool:
    """The lookup is the vendor's website (the listed registered domain itself, or www. in front of it)."""
    return listed.count(".") == 1 and domain in (listed, "www." + listed)


def parse_extra(text: str | None) -> dict[str, list[str]]:
    """Settings › Threat intel & traps › *Risky services: your own names*: one ``kind: domain`` per line (or comma
    separated), e.g. ``remote_access: mysupport.example``. Lines without a known kind are skipped."""
    out: dict[str, list[str]] = {}
    for line in (text or "").replace(";", "\n").replace(",", "\n").splitlines():
        kind, sep, domain = line.partition(":")
        kind, domain = kind.strip().lower(), domain.strip().lower().lstrip("*.").rstrip(".")
        if sep and kind in KINDS and domain and " " not in domain:
            out.setdefault(kind, []).append(domain)
    return out


def check_extra(text: str | None) -> None:
    """Raises ValueError naming the first line that is not ``kind: domain``."""
    for line in (text or "").replace(";", "\n").replace(",", "\n").splitlines():
        if not line.strip():
            continue
        kind, sep, domain = line.partition(":")
        domain = domain.strip().lstrip("*.")
        if not sep or kind.strip().lower() not in KINDS or not domain or " " in domain or "/" in domain:
            raise ValueError(f"'{line.strip()}' is not 'kind: domain' (kinds: {', '.join(KINDS)})")


class ServiceWatch:
    def __init__(self, settings: Settings, internal: Callable[[Any], bool]) -> None:
        self.s = settings
        self.internal = internal
        self._table: tuple[tuple, dict[str, tuple[str, str]]] | None = None

    def kinds(self) -> list[str]:
        if not getattr(self.s, "svc_enabled", True):
            return []
        on = {p.strip().lower() for p in (getattr(self.s, "svc_kinds", "") or "").split(",") if p.strip()}
        return [k for k in KINDS if k in on]

    def table(self) -> dict[str, tuple[str, str]]:
        """domain -> (kind, service name), for the kinds that are on, with your own additions."""
        key = (getattr(self.s, "svc_enabled", True), getattr(self.s, "svc_kinds", ""), getattr(self.s, "svc_extra", ""))
        if self._table and self._table[0] == key:
            return self._table[1]
        out: dict[str, tuple[str, str]] = {}
        extra = parse_extra(getattr(self.s, "svc_extra", ""))
        for kind in self.kinds():
            for name, domains in SERVICES[kind].items():
                for d in domains:
                    out[d] = (kind, name)
            for d in extra.get(kind, []):
                out[d] = (kind, d)
        self._table = (key, out)
        return out

    @staticmethod
    def lookup(table: dict[str, tuple[str, str]], domain: str) -> tuple[str, str, str] | None:
        """(kind, service, listed name) of a domain: itself or a parent."""
        parts = domain.lower().rstrip(".").split(".")
        for i in range(len(parts) - 1):
            cand = ".".join(parts[i:])
            if hit := table.get(cand):
                return (*hit, cand)
        return None

    async def run(self, watermark, commit) -> None:
        last, current = await watermark("services")
        table = self.table()
        if current <= last or not table:
            await commit("services", current)
            return
        pool = db.pool()
        allow_dev = Matcher(getattr(self.s, "svc_allow", ""))
        allow_dom = (ignore_list(getattr(self.s, "svc_allow_domains", "")) + ignore_list(self.s.intel_allow)
                     + ignore_list(self.s.dns_ignore_domains))
        limits = await device_limits()

        async def mode(ip: str) -> str:
            """alert / silent / off for this device (Settings: devices that may; Devices page: its own setting)."""
            own = limit(limits, "", ip, "risky_services", None)
            if own:
                return own
            if not allow_dev:
                return "alert"
            mac = await pool.fetchval("SELECT mac FROM devices WHERE ip = $1::inet OR $1::inet = ANY(ips) "
                                      "ORDER BY last_seen DESC LIMIT 1", ip) if allow_dev.macs else None
            return "off" if allow_dev.match(ip, mac) else "alert"

        # ---- names: DNS lookups and TLS server names
        rows = await pool.fetch(
            "SELECT host(src_ip) ip, domain, count(*) n, min(ts) first, max(ts) last, "
            "bool_and(action IN ('block', 'drop', 'nxdomain')) blocked FROM events WHERE id > $1 AND id <= $2 "
            "AND source IN ('unbound', 'suricata', 'dns') AND domain IS NOT NULL AND src_ip IS NOT NULL GROUP BY 1, 2",
            last, current)
        hits: dict[tuple[str, str, str], dict[str, Any]] = {}
        for r in rows:
            ip, domain = r["ip"], r["domain"].lower().rstrip(".")
            if not self.internal(ip) or not (hit := self.lookup(table, domain)):
                continue
            if allow_dom and ignored_domain(domain, allow_dom):
                continue
            kind, service, listed = hit
            if kind in WEBSITE_KINDS and website_visit(domain, listed):
                continue
            h = hits.setdefault((ip, kind, service), {"n": 0, "domains": set(), "first": r["first"], "last": r["last"],
                                                      "blocked": True})
            h["n"] += r["n"]
            h["domains"].add(domain)
            h["first"], h["last"] = min(h["first"], r["first"]), max(h["last"], r["last"])
            h["blocked"] = h["blocked"] and bool(r["blocked"])
        for (ip, kind, service), h in hits.items():
            if (m := await mode(ip)) == "off":
                continue
            await self._raise(ip, kind, service, h, silent=m == "silent")

        # ---- DoH / DoH3 / DoQ straight to a public resolver's address
        if "doh" in self.kinds():
            conns = await pool.fetch(
                f"SELECT host(src_ip) src, host(dst_ip) dst, count(*) n, min(ts) first, max(ts) last, {ALLOWED_AGG} passed, "
                f"{FW_BLOCKED_AGG} fw_blocked, {FW_RULE_AGG} fw_rule, array_agg(DISTINCT dst_port) ports FROM events "
                "WHERE id > $1 AND id <= $2 AND source = 'firewall' AND src_ip IS NOT NULL AND dst_ip = ANY($3::inet[]) "
                "AND (dst_port = 443 OR (dst_port = 853 AND proto = 'udp')) GROUP BY 1, 2", last, current, list(DOH_ADDRESSES))
            per: dict[tuple[str, str], dict[str, Any]] = {}
            for r in conns:
                if not self.internal(r["src"]) or (allow_dom and r["dst"] in allow_dom):
                    continue
                service = DOH_ADDRESSES[r["dst"]]
                h = per.setdefault((r["src"], service), {"n": 0, "domains": set(), "first": r["first"], "last": r["last"],
                                                         "blocked": True, "how": ""})
                h["n"] += r["n"]
                h["domains"].add(r["dst"] + (":853/udp" if 853 in (r["ports"] or []) else ":443"))
                h["first"], h["last"] = min(h["first"], r["first"]), max(h["last"], r["last"])
                h["blocked"] = h["blocked"] and was_blocked(r["passed"], r["fw_blocked"])
                h["how"] = verdict(r["passed"], r["fw_blocked"], r["fw_rule"])
            for (ip, service), h in per.items():
                if (m := await mode(ip)) == "off":
                    continue
                await self._raise(ip, "doh", service, h, silent=m == "silent", by_address=True)
        await commit("services", current)

    async def _raise(self, ip: str, kind: str, service: str, h: dict[str, Any], silent: bool, by_address: bool = False) -> None:
        k = KINDS[kind]
        rule = k["rule"]
        rating = Rating(k["severity"], k["why"], sticky=True)
        if h["blocked"]:
            rating.note("every lookup / connection was blocked")
        ev = await evidence(ip, rule)
        corroborate(rating, ev, 1)
        if kind == "exfil" and service == "public IP check" and not ev.get("other_alerts"):
            # asking "what is my public address" is what installers, VPN clients and dynamic DNS do all day: only worth
            # an alert next to other signs (then it is the first step of a stealer / bot checking where it landed)
            return
        names = sorted(h["domains"])
        what = "connected to" if by_address else "looked up"
        await raise_alert(
            rule, rating, f"{k['label']}: {ip} uses {service}", f"svc:{rule}:{ip}:{service}", src_ip=ip,
            count=h["n"], span=(h["first"], h["last"]), silent=silent,
            blocked=h["blocked"] and "every lookup / connection was blocked",
            events={"src": ip, "dst": names[0].split(":")[0]} if by_address else {"ip": ip, "q": names[0]},
            data={"service": service, "kind": kind, "domains": names[:20]},
            description=f"{ip} {what} {', '.join(names[:8])} ({service}, {h['n']}×"
                        + (f"; {h['how']}" if h.get("how") else "") + f"). {k['fix']} "
                        "Expected? Devices › settings › Risky services for this device, or Settings › Threat intel & "
                        "traps › Risky services (devices that may / names to skip).")
