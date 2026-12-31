"""Setup checklist: per data source, what is arriving, through which channel, and what (not) to do.

Channels are told apart by the event's dedupe id: API pulls set ``uid`` (dns:, ngx:, ids:, cs-, qf:),
syslog lines don't.
Each check returns a status:
  ok        - receiving, nothing to do
  action    - something has to be done to get this data (``todo``)
  duplicate - the same data arrives twice; switch one channel off (``todo``)
  optional  - not set up / not installed; only needed if you use it
  info      - working, with a tip
"""
from __future__ import annotations

import os
import time
from datetime import datetime, timezone
from typing import Any

from . import db
from .config import Settings, local_time
from .ingest import STATS

PRIV = "System › Access › Users › (Looking Glass user) › Privileges"


def _job(poller: dict[str, Any], name: str) -> dict[str, Any]:
    return poller.get(name) or {}


def _api_problem(job: dict[str, Any], what: str) -> str | None:
    if job.get("forbidden"):
        return f"The OPNsense API user may not read {what}: add the matching page under {PRIV} (or 'GUI - All pages')."
    if job.get("ok") is False and not job.get("unsupported"):
        return f"API error: {job.get('error')}"
    return None


async def run(settings: Settings) -> dict[str, Any]:
    pool = db.pool()
    rows = await pool.fetch(
        "SELECT source, uid IS NOT NULL AS api, coalesce(program, '') AS program, count(*) n, max(ts) last, "
        "count(*) FILTER (WHERE action ~ '^http_') http, count(*) FILTER (WHERE src_ip IS NULL) no_ip, "
        # Unbound syslog lines that are query / reply log lines (service messages have no action)
        "count(*) FILTER (WHERE action IN ('query', 'reply') OR (source = 'unbound' AND action NOT IN ('block'))) queries, "
        "count(*) FILTER (WHERE action = 'block') blocks "
        "FROM events WHERE ts > now() - interval '24 hours' GROUP BY 1, 2, 3")
    agg: dict[str, dict[str, Any]] = {}

    def add(key: str, r: Any) -> None:
        a = agg.setdefault(key, {"n": 0, "last": None, "http": 0, "no_ip": 0, "queries": 0, "blocks": 0})
        a["n"] += r["n"]
        a["http"] += r["http"]
        a["queries"] += r["queries"]
        a["blocks"] += r["blocks"]
        a["no_ip"] += r["no_ip"]
        if r["last"] and (a["last"] is None or r["last"] > a["last"]):
            a["last"] = r["last"]

    for r in rows:
        src = r["source"]
        add(src, r)
        add(f"{src}:{'api' if r['api'] else 'syslog'}", r)
    # Q-Feeds blocks also arrive as the firewall log lines of its rules (tagged with the blocklist)
    qf = await pool.fetchrow("SELECT count(*) n, max(ts) last FROM events WHERE source = 'firewall' "
                             "AND lower(data->>'blocklist') = 'q-feeds' AND ts > now() - interval '24 hours'")
    if qf and qf["n"]:
        add("qfeeds", {"n": qf["n"], "last": qf["last"], "http": 0, "no_ip": 0, "queries": 0, "blocks": qf["n"]})

    def n(key: str) -> int:
        return agg.get(key, {}).get("n", 0)

    def last(*keys: str) -> Any:
        vals = [agg[k]["last"] for k in keys if k in agg and agg[k]["last"]]
        return max(vals).isoformat() if vals else None

    poller = await db.get_snapshot("poller_status") or {}
    vpn = await db.get_snapshot("vpn") or {}
    # syslog evidence: lines received since start, or syslog-born events stored in the last 24 hours
    syslog_db = sum(r["n"] for r in rows if not r["api"] and r["source"] not in ("unraid", "docker"))
    syslog_total = max(STATS.received, syslog_db)
    checks: list[dict[str, Any]] = []

    def check(id_: str, name: str, status: str, via: list[str], summary: str, todo: list[str] | None = None,
              avoid: list[str] | None = None, count: int | None = None, last_seen: Any = None, link: str | None = None) -> None:
        checks.append({"id": id_, "name": name, "status": status, "via": via, "summary": summary, "todo": todo or [],
                       "avoid": avoid or [], "count": count, "last": last_seen, "link": link})

    # ------------------------------------------------------------- basics ---
    sysjob = _job(poller, "system")
    if not settings.opnsense_enabled:
        check("api", "OPNsense API", "action", [], "Not configured - system state, DNS statistics, VPN, Suricata, "
              "CrowdSec and Q-Feeds all come from the API.",
              ["Looking Glass › Settings › OPNsense: enter URL, API key and secret, Test connection, Save."], link="/settings#opnsense")
    elif sysjob.get("ok"):
        forbidden = sorted(k for k, v in poller.items() if v.get("forbidden"))
        check("api", "OPNsense API", "info" if forbidden else "ok", ["API"],
              "Connected." + (f" Refused for: {', '.join(forbidden)}." if forbidden else ""),
              [f"{PRIV}: allow the pages for {', '.join(forbidden)} (simplest: 'GUI - All pages')."] if forbidden else [],
              last_seen=sysjob.get("last"))
    else:
        check("api", "OPNsense API", "action", ["API"], f"Not working: {sysjob.get('error') or 'waiting for the first poll'}",
              ["Check URL, key and secret under Looking Glass › Settings › OPNsense (Test connection)."], link="/settings#opnsense")

    if not settings.syslog_enabled:
        check("syslog", "Remote syslog", "optional", [], "The syslog receiver is disabled (SYSLOG_ENABLED=false).")
    elif not syslog_total:
        check("syslog", "Remote syslog", "action", [], "Nothing received yet. Firewall, login and system logs only arrive this way.",
              ["OPNsense › System › Settings › Logging › Remote › +: Transport UDP(4), Applications empty, Levels info and up, "
               "Hostname = Docker host IP, Port = the published syslog port (514), rfc5424 ✓, Save, Apply."])
    else:
        check("syslog", "Remote syslog", "ok", ["syslog"],
              f"{syslog_db:,} syslog events stored in 24 hours"
              + (f"; sending: {', '.join(STATS.senders)}." if STATS.senders else "."), count=syslog_db)
    if settings.syslog_enabled and not settings.syslog_allowed_senders.strip():
        check("syslog_senders", "Syslog allowed senders", "info", [],
              "Every device on the network can send log lines to Looking Glass - made-up lines can raise false alerts "
              "(and, with automatic blocking on, get an address blocked).",
              ["Looking Glass › Settings › Ingestion & network › Syslog allowed senders: the addresses of OPNsense and "
               "the other devices that send logs"
               + (f" (sending now: {', '.join(list(STATS.senders)[:10])})." if STATS.senders else ".")],
              link="/settings#ingest")

    # ----------------------------------------------------------- firewall ---
    fw_sys = n("firewall:syslog")
    pull = settings.firewall_log_pull.lower()
    if STATS.by_source.get("firewall") and pull == "always":
        check("firewall", "Firewall", "duplicate", ["syslog", "API"], "filterlog arrives via syslog and is also pulled via the API.",
              ["Looking Glass › Settings › OPNsense › Pull firewall log via API: set to 'auto'."], count=fw_sys, last_seen=last("firewall"))
    elif fw_sys:
        check("firewall", "Firewall", "ok", ["syslog"], "filterlog via syslog (the API pull switches itself off).",
              avoid=["Pull firewall log via API = 'always' (would duplicate)."], count=fw_sys, last_seen=last("firewall"), link="/dash/firewall")
    elif n("firewall"):
        check("firewall", "Firewall", "info", ["API"], "Pulled from the live firewall log via the API (up to 1000 lines per poll, "
              "busy periods can be incomplete).",
              ["For complete logs send filterlog via remote syslog (Applications empty or 'filter (filterlog)')."],
              count=n("firewall"), last_seen=last("firewall"), link="/dash/firewall")
    else:
        check("firewall", "Firewall", "action", [], "No firewall log lines in 24 hours.",
              ["Set up remote syslog (above).", "OPNsense › Firewall › Rules: tick 'Log packets' on the rules you care about "
               "(default block rules are logged already)."])

    # ---------------------------------------------------------------- DNS ---
    # only query / reply / blocked-name log lines duplicate the API - Unbound's own service messages don't
    dns_api = n("unbound:api")
    dns_q_sys = agg.get("unbound:syslog", {}).get("queries", 0)
    dns_b_sys = agg.get("unbound:syslog", {}).get("blocks", 0)
    dns_sys = dns_q_sys + dns_b_sys
    uq = _job(poller, "unbound_queries")
    dns_link = "/dash/dns"
    if not settings.unbound_query_pull and not dns_sys:
        check("dns", "DNS (Unbound)", "action", [], "API pull is switched off and no Unbound query logs arrive via syslog.",
              ["Looking Glass › Settings › OPNsense › Pull Unbound DNS queries: on."])
    elif dns_api and dns_sys:
        what = [x for x, on in (("'Log queries'", dns_q_sys), ("'Log local actions'", dns_b_sys)) if on]
        check("dns", "DNS (Unbound)", "duplicate", ["API", "syslog"],
              f"Queries arrive twice: from the Unbound statistics API and as Unbound log lines ({dns_q_sys:,} query / reply "
              f"lines, {dns_b_sys:,} blocked-name lines in 24h).",
              [f"OPNsense › Services › Unbound DNS › Advanced: untick {' and '.join(what)} (and 'Log replies' if ticked), Save. "
               "The API already has every query with client and blocklist."],
              count=dns_api, last_seen=last("unbound"), link=dns_link)
    elif dns_api:
        miss = agg.get("unbound:api", {}).get("no_ip", 0)
        check("dns", "DNS (Unbound)", "info" if miss else "ok", ["API"],
              "Per-client queries from the Unbound statistics API." +
              (f" {miss:,} queries have a client hostname Looking Glass couldn't map to an IP." if miss else ""),
              ["Give those devices a DHCP lease or static mapping on OPNsense so they show up in the device list."] if miss else [],
              avoid=["Unbound › Advanced › Log queries / Log replies (would duplicate every query)."],
              count=dns_api, last_seen=last("unbound"), link=dns_link)
    elif uq.get("forbidden"):
        check("dns", "DNS (Unbound)", "action", ["API"], "The API user may not read Unbound statistics.",
              [f"{PRIV}: add 'Reporting: Unbound DNS' (or 'GUI - All pages')."])
    elif dns_sys:
        check("dns", "DNS (Unbound)", "info", ["syslog"], "Query log lines via syslog.",
              ["Better: OPNsense › Reporting › Settings › Unbound DNS statistics ✓ (adds blocklist info), then untick "
               "'Log queries' / 'Log replies' in Unbound › Advanced to avoid duplicates."], count=dns_sys, last_seen=last("unbound"), link=dns_link)
    else:
        check("dns", "DNS (Unbound)", "action", ["API"] if uq.get("ok") else [],
              "No DNS queries yet." + (f" {_api_problem(uq, 'Unbound statistics')}" if _api_problem(uq, "Unbound statistics") else ""),
              ["OPNsense › Reporting › Settings: tick 'Unbound DNS statistics', Save. (No Unbound query logging needed.)"])

    # ---------------------------------------------------------------- IDS ---
    # alerts of the eve syslog output carry the same key as the API's (one is kept), its other records (TLS ...) are
    # no alerts: only the plain alert lines of 'Enable syslog alerts' are stored next to the API's
    ids_api = n("suricata:api")
    ids_plain = await pool.fetchval(
        "SELECT count(*) FROM events WHERE source = 'suricata' AND uid IS NULL AND ts > now() - interval '24 hours' "
        "AND action IN ('alert', 'drop', 'blocked', 'reject') AND data->>'app_proto' IS NULL AND data ? 'classification'")
    ids_sys = n("suricata:syslog")
    ij = _job(poller, "ids")
    if ids_api and ids_plain and settings.ids_pull:
        check("ids", "Suricata", "duplicate", ["API", "syslog"], "Alerts arrive via the API and as syslog alert lines.",
              ["OPNsense › Services › Intrusion Detection › Administration: untick 'Enable syslog alerts' (the API already "
               "pulls every alert; 'Enable eve syslog output' can stay on - its alerts are recognised as the same ones), or "
               "switch off Looking Glass › Settings › OPNsense › Pull Suricata alerts."],
              count=ids_api, last_seen=last("suricata"), link="/dash/threats#suricata")
    elif ij.get("ok") and settings.ids_pull:
        check("ids", "Suricata", "ok", ["API"], "Alerts pulled via the API." + ("" if ids_api else " No alerts in 24 hours."),
              avoid=["'Enable syslog alerts' in Intrusion Detection (would duplicate; eve syslog output is fine)."], count=ids_api, last_seen=last("suricata"), link="/dash/threats#suricata")
    elif ids_sys:
        check("ids", "Suricata", "ok", ["syslog"], "Alerts via syslog.", count=ids_sys, last_seen=last("suricata"), link="/dash/threats#suricata")
    elif ij.get("forbidden"):
        check("ids", "Suricata", "action", [], "The API user may not read Suricata alerts.",
              [f"{PRIV}: add 'Services: Intrusion Detection' (or 'GUI - All pages')."])
    else:
        check("ids", "Suricata", "optional", [], "Intrusion Detection not enabled on OPNsense (or the pull is off).")

    # ------------------------------------------------- CrowdSec / Q-Feeds ---
    j = _job(poller, "crowdsec")
    if j.get("ok") and settings.crowdsec_pull:
        await _crowdsec_check(check, n("crowdsec"), last("crowdsec"))
    for key, name, job, pulled, page, hint in (
            ("crowdsec", "CrowdSec", "crowdsec", settings.crowdsec_pull, "Services: CrowdSec", ""),
            ("qfeeds", "Q-Feeds", "qfeeds", settings.qfeeds_pull, "Q-Feeds",
             " Events only exist for logged firewall rules that use the Q-Feeds aliases.")):
        j = _job(poller, job)
        if key == "crowdsec" and j.get("ok") and pulled:
            continue  # _crowdsec_check
        if j.get("ok") and pulled:
            check(key, name, "ok", ["API"], "Pulled via the API (no syslog needed)." + ("" if n(key) else f" Nothing in 24 hours.{hint}"),
                  count=n(key), last_seen=last(key), link=f"/dash/threats#{key}")
        elif j.get("forbidden"):
            check(key, name, "action", [], f"The API user may not read {name}.", [f"{PRIV}: add '{page}' (or 'GUI - All pages')."])
        else:
            check(key, name, "optional", [], f"{name} plugin not installed (or the pull is off).")

    # -------------------------------------------------------- logins, VPN ---
    auth = n("auth")
    if auth:
        check("auth", "Logins (GUI, SSH, API)", "ok", ["syslog"], "Login events received.", count=auth, last_seen=last("auth"), link="/dash/auth")
    elif syslog_total:
        check("auth", "Logins (GUI, SSH, API)", "info", ["syslog"], "No login lines in 24 hours. That is normal if nobody logged in.",
              ["If you did log in: leave Applications empty in OPNsense remote logging (sshd and API-key failures have no "
               "entry in that list; GUI logins need 'audit')."], link="/dash/auth")
    else:
        check("auth", "Logins (GUI, SSH, API)", "action", [], "Logins only arrive via remote syslog.", ["Set up remote syslog (above)."])

    vj = _job(poller, "vpn")
    errs = (vpn.get("errors") or {}) if isinstance(vpn, dict) else {}
    parts = []
    wg = (vpn.get("wireguard") or {}) if isinstance(vpn, dict) else {}
    if wg.get("peers") is not None:
        parts.append(f"WireGuard {len(wg.get('peers') or [])} peer(s), {wg.get('online', 0)} online")
    if isinstance(vpn.get("openvpn") if isinstance(vpn, dict) else None, list):
        parts.append(f"OpenVPN {sum(1 for c in vpn['openvpn'] if c.get('common_name'))} session(s)")
    if isinstance(vpn.get("ipsec") if isinstance(vpn, dict) else None, list):
        parts.append(f"IPsec {len(vpn['ipsec'])} tunnel(s)")
    forbidden_vpn = [k for k, v in errs.items() if v in (401, 403)]
    if not settings.vpn_pull:
        check("vpn", "VPN (WireGuard, OpenVPN, IPsec)", "action", [], "VPN status pull is switched off - WireGuard has no logs at all.",
              ["Looking Glass › Settings › OPNsense › Pull VPN status: on."])
    elif forbidden_vpn:
        check("vpn", "VPN (WireGuard, OpenVPN, IPsec)", "action", ["API"], f"The API user may not read: {', '.join(forbidden_vpn)}.",
              [f"{PRIV}: add the VPN pages for {', '.join(forbidden_vpn)} (or 'GUI - All pages')."], link="/dash/vpn")
    elif vj.get("ok"):
        check("vpn", "VPN (WireGuard, OpenVPN, IPsec)", "ok", ["API"] + (["syslog"] if n("vpn:syslog") else []),
              ("; ".join(parts) or "No VPN configured") + ". Live status via the API (WireGuard writes no connection logs).",
              count=n("vpn"), last_seen=last("vpn"), link="/dash/vpn")
    else:
        check("vpn", "VPN (WireGuard, OpenVPN, IPsec)", "info", [], _api_problem(vj, "VPN status") or "Waiting for the first poll.")

    # ------------------------------------------------- devices, system ---
    arp, leases = _job(poller, "arp"), _job(poller, "leases")
    if arp.get("ok") or leases.get("ok"):
        check("devices", "Devices (ARP, DHCP leases)", "ok", ["API"], "ARP table and DHCP leases (Kea / dnsmasq / ISC) via the API. "
              "Nothing else needed; DHCP log lines over syslog are optional.", link="/devices")
    else:
        check("devices", "Devices (ARP, DHCP leases)", "info", [], _api_problem(arp, "ARP / DHCP leases") or "Waiting for the first poll.")

    opn_sys = n("system")
    if opn_sys:
        check("system", "OPNsense system logs", "ok", ["syslog"], "Kernel, service and other system messages received.",
              count=opn_sys, last_seen=last("system"), link="/dash/syslog")
    elif syslog_total:
        check("system", "OPNsense system logs", "action", ["syslog"], "Syslog arrives, but no general system messages.",
              ["OPNsense › System › Settings › Logging › Remote › your destination: clear the Applications selection "
               "(general system messages have no entry in that list), Save, Apply."], link="/dash/syslog")
    else:
        check("system", "OPNsense system logs", "action", [], "Only via remote syslog.", ["Set up remote syslog (above)."])

    # --------------------------------------------------------- time stamps ---
    if STATS.clock_offsets:
        offs = ", ".join(f"{ip}: {o / 3600:+g} h" for ip, o in STATS.clock_offsets.items())
        check("clock", "Syslog time stamps", "action", ["syslog"],
              f"Time stamps from {offs} are off by whole hours: the sender writes local time without a time zone "
              f"(BSD syslog format) and Looking Glass reads it as {settings.timezone or 'UTC'}. Corrected automatically, "
              "but fix it at the source so times are exact around daylight-saving changes.",
              ["OPNsense › System › Settings › Logging › Remote › your destination (pencil): tick 'RFC5424' (time "
               "stamps with zone), Save, Apply.",
               "Or: Looking Glass › Settings › Ingestion & network › Time zone: the zone of OPNsense, e.g. Europe/Amsterdam "
               "(same as OPNsense › System › Settings › General › Timezone)."])
    elif STATS.future_clamped > 20:
        parts, steps = [], []
        hours = minutes = False
        for src, f in sorted(STATS.future_by_source.items(), key=lambda x: -x[1]["n"]):
            ahead = f["max_ahead"]
            whole_h = ahead >= 3000 and min(ahead % 3600, 3600 - ahead % 3600) <= 180
            hours |= whole_h
            minutes |= not whole_h
            when = f"{round(ahead / 3600)} h" if whole_h else f"{ahead // 60} min" if ahead >= 120 else f"{ahead} s"
            parts.append(f"{src} ({f['n']:,}×, up to {when} ahead{', from ' + f['host'] if f.get('host') else ''})")
        if hours:
            steps += ["Whole hours ahead = a time zone mix-up. OPNsense › System › Settings › General › Timezone must be "
                      "your real zone (e.g. Europe/Amsterdam), and Looking Glass › Settings › Ingestion & network › "
                      f"Time zone the same zone (now: {settings.timezone or 'UTC'}).",
                      "For syslog: OPNsense › System › Settings › Logging › Remote › your destination (pencil): tick "
                      "'RFC5424' (time stamps with zone), Save, Apply."]
        if minutes:
            steps += ["Minutes ahead = a clock running fast, on OPNsense or on the Docker host. Compare: OPNsense › "
                      "Lobby › Dashboard (System time) against a shell on the Docker host: date -u (Looking Glass uses "
                      "the host's clock).",
                      "OPNsense running fast: Services › Network Time › General: add time servers (e.g. pool.ntp.org), "
                      "Save. Docker host running slow: enable NTP there (e.g. timedatectl set-ntp true; on Unraid: "
                      "Settings › Date and Time › Use NTP: Yes)."]
        check("clock", "Event time stamps", "info", [], f"{STATS.future_clamped:,} events since the last start claimed a "
              f"time in the future and were stored with their receive time instead: {'; '.join(parts) or 'unknown source'}. "
              f"Looking Glass clock now: {local_time(settings, seconds=True)} {settings.timezone or 'UTC'} "
              f"({datetime.now(timezone.utc):%H:%M:%S} UTC).", steps)

    # ------------------------------------------------- behaviour & intel ---
    if settings.behavior_enabled:
        prof = await db.pool().fetchrow("SELECT count(DISTINCT key) devices, min(first_seen) since FROM device_profile")
        profiled, since = (prof["devices"], prof["since"]) if prof else (0, None)  # not "n": that is the count helper
        days = (time.time() - since.timestamp()) / 86400 if since else 0
        check("behavior", "Behaviour learning", "ok" if days >= settings.behavior_min_days else "info", [],
              f"{profiled} devices profiled, learning for {days:.1f} days." + ("" if days >= settings.behavior_min_days else
              f" New-behaviour alerts start after {settings.behavior_min_days} days per device."),
              link="/settings#behavior")
    feeds = await db.kv_get("intel:status", {}) or {}
    bad = {k: v for k, v in feeds.items() if v.get("enabled") and v.get("ok") is False}
    if bad:
        need_key = any("Auth-Key" in (v.get("error") or "") for v in bad.values())
        check("intel", "Threat feeds", "action", ["internet"], "Not downloaded: " + "; ".join(
              f"{k}: {v.get('error')}" for k, v in bad.items())[:600],
              ["Looking Glass › Settings › Threat intel & traps › abuse.ch Auth-Key: get a free key at auth.abuse.ch "
               "(log in, Optional › Generate Auth-Key), Save, then Update feeds now."] if need_key else
              ["The container needs internet access (HTTPS) to abuse.ch and torproject.org; or switch the feed off."],
              link="/settings#intel")
    elif any(v.get("ok") for v in feeds.values()):
        total = sum(v.get("count") or 0 for v in feeds.values())
        check("intel", "Threat feeds", "ok", ["internet"], f"{total:,} indicators from "
              f"{sum(1 for v in feeds.values() if v.get('ok'))} feeds.", link="/settings#intel")
    tls = await db.pool().fetchval("SELECT count(*) FROM events WHERE ts > now() - interval '1 day' AND source = 'suricata' "
                                   "AND coalesce(data->>'ja3', data->>'ja4', data->>'ja3_hash') IS NOT NULL")
    if settings.intel_ja3 or settings.behavior_new_tls:
        # OPNsense's 'eve syslog output' holds alerts only (its TLS records go to eve.json on the firewall, which the
        # API does not hand out): fingerprints arrive with alerts on TLS connections, or as TLS records from a
        # Suricata that is set up to send them
        check("tls", "TLS fingerprints (JA3/JA4)", "ok" if tls else "optional", ["API", "syslog"],
              f"{tls:,} Suricata records with TLS fingerprints in 24 h." if tls else
              "None in 24 hours. OPNsense sends TLS fingerprints only with Suricata alerts on TLS connections (its eve "
              "syslog output has no separate TLS records), so 'malware TLS fingerprints' and 'new TLS program' only see "
              "connections that raised an alert. Nothing to set up - this is as much as OPNsense gives.")
    if settings.exposure_watch:
        ex = await db.kv_get("exposure:status")
        if ex:
            check("exposure", "Exposure watch", "ok" if ex.get("api") else "info", ["API"],
                  f"{ex.get('rules')} rules / port forwards compared." + ("" if ex.get("api") else
                  " Port forwards and rule details are not in this OPNsense version's API (25.7+); only rule names are compared."),
                  [] if ex.get("api") else ["Optional: give the API user the privileges 'Firewall: Rules' and "
                                            "'Firewall: NAT: Port Forward' (System › Access › Users › your API user)."])
    canaries = settings.canary_targets.strip()
    check("canary", "Canary addresses", "ok" if canaries else "optional", [],
          "Configured." if canaries else "None set. A canary is an address / port nothing should ever use - any contact is "
          "a strong sign of someone exploring the network.",
          [] if canaries else ["Looking Glass › Settings › Threat intel & traps › Canary addresses, e.g. "
                               "192.168.1.1:23 and 192.168.1.1:445 (unused ports on the firewall's LAN address).",
                               "OPNsense › Firewall › Rules › LAN: a block rule for those ports with 'Log' ticked, above the "
                               "allow rules - so the firewall logs every attempt."], link="/settings#intel")

    # ------------------------------------------------------------- extras ---
    status = await db.get_snapshot("unraid_status") or {}
    for sid, st in status.items():
        check(f"unraid{sid}", f"Unraid: {st.get('name')}", "ok" if st.get("ok") else "action", ["API"],
              "Connected." if st.get("ok") else f"Not reachable: {st.get('error')}",
              [] if st.get("ok") else ["Looking Glass › Settings › Unraid servers: check URL and API key (Test connection)."],
              last_seen=st.get("last"), link="/unraid")
    uni = await db.get_snapshot("unifi:status") or {}
    if not settings.unifi_enabled:
        check("unifi", "UniFi controller", "optional", [], "Not configured. Optional: access points, switches, Wi-Fi clients "
              "and where each device is connected (shown in alerts).", ["Looking Glass › Settings › UniFi: URL + API key "
              "(UniFi OS console) or a local username / password (self-hosted Network Application)."], link="/settings#unifi")
    elif uni.get("ok") is False:
        check("unifi", "UniFi controller", "action", ["API"], f"Not reachable: {uni.get('error')}",
              ["Looking Glass › Settings › UniFi: check URL, port and credentials with Test connection."],
              last_seen=uni.get("last"), link="/settings#unifi")
    elif not uni:
        check("unifi", "UniFi controller", "info", ["API"], "Connecting…", link="/unifi")
    else:
        classic = "classic" in str(uni.get("mode") or "")
        sections = uni.get("sections") or {}
        failed = [k for k, v in sections.items() if not v.get("ok")]
        check("unifi", "UniFi controller", "ok" if classic and not failed else "info", ["API"],
              f"Connected ({uni.get('mode')}, Network {uni.get('version')})." +
              (f" Not working: {', '.join(failed)}." if failed else "") +
              ("" if classic else " Only the integration API answers: no SSID, signal, switch ports, events or rogue APs."),
              [] if classic else ["For full data: also enter a local UniFi username / password with a View Only role "
                                  "(Looking Glass › Settings › UniFi)."],
              avoid=["Turning on UniFi's SIEM / remote syslog towards Looking Glass as well - the API already delivers "
                     "these events."], count=n("unifi"), last_seen=last("unifi") or uni.get("last"), link="/unifi")
    br = await db.get_snapshot("backrest:status") or {}
    if not settings.backrest_enabled:
        check("backrest", "Backrest (backups)", "optional", [], "Not configured. Optional: status, history, speed and "
              "alerts of your Backrest / restic backups under Systems & devices › Backups.",
              ["Looking Glass › Settings › Backrest: the Backrest URL with its port (default 9898), plus a Backrest "
               "username / password when its authentication is on."], link="/settings#backrest")
    elif br.get("ok") is False:
        check("backrest", "Backrest (backups)", "action", ["API"], f"Not reachable: {br.get('error')}",
              ["Looking Glass › Settings › Backrest: check URL, port and login with Test connection.",
               "The Backrest container must be reachable from Looking Glass (same Docker network, or the host's IP "
               "address and the mapped port)."], last_seen=br.get("last"), link="/settings#backrest")
    elif not br:
        check("backrest", "Backrest (backups)", "info", ["API"], "Connecting…", link="/backups#backrest")
    else:
        failed = [k for k, v in (br.get("sections") or {}).items() if not v.get("ok")]
        check("backrest", "Backrest (backups)", "ok" if not failed else "info", ["API"],
              f"Connected{' to ' + br['instance'] if br.get('instance') else ''}." +
              (" No summary dashboard (Backrest 1.6+ needed for next run times and 30-day counts)." if failed else ""),
              last_seen=br.get("last"), link="/backups")
    bi = await db.get_snapshot("bichon:status") or {}
    if not settings.bichon_enabled:
        check("bichon", "Bichon (mail archive)", "optional", [], "Not configured. Optional: sync state, history and "
              "alerts of your Bichon mail archive under Systems & devices › Backups.",
              ["Bichon › API tokens: a new token with 'Metrics only' ticked.",
               "Looking Glass › Settings › Bichon: the Bichon URL with its port (default 15630) and that token."],
              link="/settings#bichon")
    elif bi.get("ok") is False:
        check("bichon", "Bichon (mail archive)", "action", ["API"], f"Not reachable: {bi.get('error')}",
              ["Looking Glass › Settings › Bichon: check URL, port and API token with Test connection.",
               "The Bichon container must be reachable from Looking Glass (same Docker network, or the host's IP "
               "address and the mapped port)."], last_seen=bi.get("last"), link="/settings#bichon")
    elif not bi:
        check("bichon", "Bichon (mail archive)", "info", ["API"], "Connecting…", link="/backups#bichon")
    else:
        check("bichon", "Bichon (mail archive)", "ok", ["API"],
              f"Connected to {bi.get('instance') or 'Bichon'}." +
              (" Sync history from Bichon." if bi.get("history") == "bichon" else
               " Metrics-only token: the sync history is built from what each poll sees."),
              last_seen=bi.get("last"), link="/backups#bichon")
    await _swag_checks(settings, check, n, last)
    geo = settings.geoip_db and os.path.exists(settings.geoip_db)
    check("geoip", "GeoIP countries", "ok" if geo else "optional", [], "GeoLite2 database loaded." if geo else
          "No GeoLite2 database - countries stay empty. Optional: download GeoLite2-City.mmdb (free MaxMind account) "
          "into the data folder and restart.")
    from . import ai_sql
    from .web.headers import UNTRUSTED_PROXIES
    used = {k: v for k, v in UNTRUSTED_PROXIES.items() if v.get("user")}
    other = {k: v for k, v in UNTRUSTED_PROXIES.items() if not v.get("user")}
    if used:
        peers = ", ".join(used)
        names = ", ".join(sorted({v["host"] for v in used.values() if v.get("host")}))
        check("proxy", "Reverse proxy", "action", [],
              f"You reach Looking Glass{f' ({names})' if names else ''} through a reverse proxy whose requests arrive from "
              f"{peers}, and that address is not trusted: every visitor is seen with it (login limits, audit log), and "
              "pages may think they are served over http. (The address is the one the proxy's connections come from - "
              "the Docker host's when the proxy runs in a container there.)",
              [f"Add  FORWARDED_ALLOW_IPS={','.join(used)}  to the environment of the Looking Glass container "
               "(docker-compose.yml / the Unraid template) and restart it. A network works too (172.18.0.0/16) when the "
               "address changes."])
    elif other:
        what = "; ".join(f"{k} (asked for {v.get('host') or '?'}, program: {v.get('agent') or '?'})" for k, v in other.items())
        check("proxy", "Forwarded requests", "info", [],
              f"Requests with an X-Forwarded-For header arrived from {what}, without anybody logged in. The header is "
              "not believed, so nothing is wrong: a monitoring program or a proxy on that machine calls Looking Glass.",
              ["Nothing to do - unless this is the reverse proxy you use for Looking Glass: then add its address to "
               "FORWARDED_ALLOW_IPS in the environment of the Looking Glass container."])
    if settings.ai_enabled and ai_sql.STATE["mode"] == "unavailable":
        check("ai_sql", "AI analyst database login", "action", [],
              "The analyst cannot run SQL queries (its other tools work): the separate read-only login they need could "
              f"not be made ({ai_sql.STATE['detail']}).",
              ["In PostgreSQL: ALTER ROLE <the Looking Glass database user> CREATEROLE;  and allow password logins "
               "of other users in pg_hba.conf (the bundled PostgreSQL container needs neither). It is "
               "tried again with the analyst's next SQL query, at most once a minute."])
    check("ai", "AI analyst", "ok" if settings.ai_enabled else "optional", [],
          f"{settings.ai_model} configured." if settings.ai_enabled else "Not configured. Optional: Settings › AI analyst.",
          link="/settings#ai")

    await _feature_checks(settings, check)
    _flag_dropped(checks, poller, status, uni)
    order = {"action": 0, "duplicate": 1, "info": 2, "ok": 3, "optional": 4}
    summary = {k: sum(1 for c in checks if c["status"] == k) for k in order}
    return {"checks": checks, "summary": summary, "generated": time.time()}


# checks whose pull can have to leave data out (Poller.dropped), and what helps when it keeps happening
DROPPED = {
    "firewall": ("firewall_log", "Send filterlog via remote syslog (see Remote syslog above): it delivers every line."),
    "dns": ("unbound_queries", "Unbound's API gives only its newest 1000 queries per read (read every 15 s while busy). "
            "If this keeps happening, a client may be flooding DNS - see the DNS dashboard's top clients."),
    "ids": ("ids", "Very many alerts at once - usually one noisy rule: see Threats › Suricata › top signatures, and "
            "consider disabling or thresholding it on OPNsense (Services › Intrusion Detection › Policy)."),
    "crowdsec": ("crowdsec", "Very many CrowdSec alerts at once - see Threats › CrowdSec."),
    "qfeeds": ("qfeeds", "Log the Q-Feeds firewall rules and send filterlog via remote syslog: every hit then arrives."),
}


async def _feature_checks(settings: Settings, check: Any) -> None:
    """The newer features: container vulnerabilities and changes, upload volume, custom rules, blocking
    targets, quarantine, AI triage and subscription, scheduled reports and PDF."""
    from . import ai_subscription, ai_triage, blocking, pdf
    from .feature_config import parse_report_scopes
    pool = db.pool()
    periodic = await db.kv_get("checks:status", {}) or {}

    def failed(name: str) -> str | None:
        st = periodic.get(name) or {}
        return None if st.get("ok", True) else str(st.get("error") or "failed")

    def last_run(name: str) -> Any:
        at = (periodic.get(name) or {}).get("at")
        return datetime.fromtimestamp(float(at), timezone.utc).isoformat() if at else None

    has_unraid = bool(await pool.fetchval("SELECT count(*) FROM unraid_servers"))

    # ---- container vulnerabilities
    if not settings.vuln_enabled:
        check("vulns", "Container vulnerabilities", "optional", [], "Off. Optional: every container image is checked against "
              "the known vulnerabilities (Grype).", ["Looking Glass › Settings › Container vulnerabilities: switch it on."],
              link="/settings#vulns")
    elif not has_unraid:
        check("vulns", "Container vulnerabilities", "action", [], "Switched on, but no Unraid server is set up: the images "
              "and their package lists come from there.", ["Looking Glass › Settings › Unraid servers: add the server."],
              link="/settings#unraid")
    else:
        vs = await db.kv_get("vulns:status", {}) or {}
        if vs.get("db_error"):
            check("vulns", "Container vulnerabilities", "action", ["internet"], f"The vulnerability database: {vs['db_error']}",
                  ["Looking Glass › Systems & devices › Unraid › Vulnerabilities › Update database. The container needs "
                   "internet access for the download."], link="/consec#vulns")
        elif not vs.get("last_run"):
            check("vulns", "Container vulnerabilities", "info", [], "Switched on; waiting for the first check (it needs the "
                  "package lists of Unraid › Packages first).", link="/consec#vulns")
        else:
            check("vulns", "Container vulnerabilities", "ok", ["API", "internet"],
                  f"{vs.get('images', 0)} images checked, {vs.get('counting', 0)} vulnerabilities counting after your settings.",
                  last_seen=datetime.fromtimestamp(float(vs["last_run"]), timezone.utc).isoformat(), link="/consec#vulns")

    # ---- container changes
    if not settings.drift_enabled:
        check("drift", "Container changes", "optional", [], "Off. Optional: an alert when a container becomes privileged, "
              "gets a sensitive folder or a new published port.", link="/settings#drift")
    elif has_unraid:
        ds = await db.kv_get("drift:status", {}) or {}
        bad = {k: v for k, v in ds.items() if v != "ok"}
        if failed("drift"):
            check("drift", "Container changes", "action", ["Docker API"], f"The last check failed: {failed('drift')}",
                  last_seen=last_run("drift"), link="/consec#changes")
        elif bad:
            check("drift", "Container changes", "action", ["Docker API"],
                  "; ".join(f"{k}: {v}" for k, v in bad.items()),
                  ["Looking Glass › Settings › Unraid servers: fill in the Docker API address of the server (a "
                   "docker-socket-proxy with CONTAINERS=1), or switch the check off under Settings › Container changes."],
                  last_seen=last_run("drift"), link="/settings#unraid")
        elif ds:
            check("drift", "Container changes", "ok", ["Docker API"], f"The containers of {', '.join(ds)} are compared with "
                  "what you accepted.", last_seen=last_run("drift"), link="/consec#changes")
        else:
            check("drift", "Container changes", "info", [], "Waiting for the first check.", link="/consec#changes")

    # ---- certificates
    if not settings.cert_enabled:
        check("certs", "Certificates", "optional", [], "Off. Optional: an alert before a certificate expires.", link="/settings#certs")
    elif failed("certs"):
        check("certs", "Certificates", "action", ["TLS"], f"The last check failed: {failed('certs')}", last_seen=last_run("certs"), link="/certs")
    else:
        n_certs = await pool.fetchval("SELECT count(*) FROM cert_status")
        check("certs", "Certificates", "ok" if n_certs else "optional", ["TLS"] if n_certs else [],
              f"{n_certs} monitored." if n_certs else "Nothing to check yet. Optional: add the hosts whose certificate matters to you.",
              last_seen=last_run("certs") if n_certs else None, link="/certs")

    # ---- SMART trends
    if has_unraid and settings.smart_enabled:
        src = await db.kv_get("smart:status", {}) or {}
        broken = {k: v for k, v in src.items() if v.startswith("error")}
        partly = [k for k, v in src.items() if v == "notifications"]
        if failed("smart") or broken:
            check("smart", "SMART trends", "action", ["folder"], failed("smart") or "; ".join(f"{k}: {v}" for k, v in broken.items()),
                  ["Mount /var/local/emhttp/smart of the Unraid server read only into the Looking Glass container and enter the folder "
                   "under Looking Glass › Settings › Capacity & disks."], last_seen=last_run("smart"), link="/settings#capacity")
        elif src:
            check("smart", "SMART trends", "info" if partly else "ok", ["array"] if partly else ["folder"],
                  f"Of {', '.join(partly)} only read errors and Unraid's own warnings are known." if partly else "Every disk is followed.",
                  ["Optional, for sector counts of every disk: mount /var/local/emhttp/smart of the server read only into the Looking Glass "
                   "container and enter the folder under Looking Glass › Settings › Capacity & disks."] if partly else [],
                  last_seen=last_run("smart"), link="/capacity#smart")

    # ---- scheduled backup of Looking Glass itself
    from . import autobackup, reputation
    own = await db.kv_get("autobackup:status", {}) or {}
    made = datetime.fromtimestamp(own["last_ok"], timezone.utc).isoformat() if own.get("last_ok") else None
    if not settings.backup_auto:
        check("ownbackup", "Backup of Looking Glass", "optional", [], "No scheduled backup. Optional, but recommended: an encrypted copy of the "
              "database and the key.", link="/settings#ownbackup")
    elif why := autobackup.problem(settings) or own.get("error"):
        check("ownbackup", "Backup of Looking Glass", "action", [], f"{why}", last_seen=made, link="/settings#ownbackup")
    else:
        check("ownbackup", "Backup of Looking Glass", "ok" if made else "info", [], f"Written to {autobackup.folder(settings)} and read back."
              if made else "Switched on; the first one is made within minutes.", last_seen=made, link="/settings#ownbackup")

    # ---- IP reputation
    rep_on = reputation.providers(settings)
    rep_bad = (await db.kv_get("reputation:state", {}) or {}).get("problems") or []
    check("reputation", "IP reputation", "optional" if not rep_on else "info" if rep_bad else "ok", ["internet"] if rep_on else [],
          "Off. Optional: what AbuseIPDB and GreyNoise know about the internet address of an alert." if not rep_on else
          "; ".join(rep_bad) if rep_bad else f"{', '.join(reputation.NAMES[p] for p in rep_on)}.", link="/settings#intel")

    # ---- upload volume
    if not settings.exfil_enabled:
        check("upload", "Upload volume", "optional", [], "Off. Optional: an alert when a device uploads far more than it "
              "normally does.", link="/settings#exfil")
    elif not settings.unifi_enabled:
        check("upload", "Upload volume", "optional", [], "Needs UniFi: the upload counters per device come from the UniFi "
              "controller.", ["Looking Glass › Settings › UniFi: connect the controller."], link="/settings#unifi")
    elif failed("upload"):
        check("upload", "Upload volume", "action", ["API"], f"The last check failed: {failed('upload')}",
              last_seen=last_run("upload"), link="/settings#exfil")
    else:
        tracked = await pool.fetchval("SELECT count(DISTINCT key) FROM device_traffic WHERE hour > now() - interval '24 hours'")
        check("upload", "Upload volume", "ok" if tracked else "info", ["API"],
              f"The upload of {tracked} devices is followed." if tracked else "Waiting for the first counters from UniFi.",
              last_seen=last_run("upload"), link="/settings#exfil")

    # ---- custom rules
    rules = await pool.fetch("SELECT name, enabled, last_error FROM custom_rules")
    if rules:
        broken = [r["name"] for r in rules if r["enabled"] and r["last_error"]]
        active = sum(1 for r in rules if r["enabled"])
        if not settings.custom_rules_enabled:
            check("custom", "Custom rules", "info", [], f"{len(rules)} rules exist, but all are paused by the switch in "
                  "Settings › Custom rules & ATT&CK.", link="/settings#custom")
        elif broken or failed("custom"):
            check("custom", "Custom rules", "action", [], ("Rules that fail: " + ", ".join(broken[:8]) + "." if broken
                  else f"The last run failed: {failed('custom')}"),
                  ["Looking Glass › Detection & response › Custom rules: open the rule, the error is shown there."],
                  last_seen=last_run("custom"), link="/rules")
        else:
            check("custom", "Custom rules", "ok", [], f"{active} of {len(rules)} rules active.", last_seen=last_run("custom"), link="/rules")
    else:
        check("custom", "Custom rules", "optional", [], "No rules of your own yet. Optional: Detection & response › Custom rules.",
              link="/rules")

    # ---- blocking: where a block goes, quarantine
    wanted = blocking.targets(settings)
    problems, todo = [], []
    if "opnsense" in wanted and not blocking.uses_alias(settings) and (settings.block_auto or len(wanted) > 1):
        problems.append("OPNsense is ticked, but no alias is filled in" if settings.opnsense_enabled else "OPNsense is not set up")
        todo.append("Looking Glass › Settings › Blocking: fill in 'OPNsense alias' (and make that alias and a block rule on OPNsense).")
    if "crowdsec" in wanted and not blocking.crowdsec_ready(settings):
        problems.append("CrowdSec is ticked, but its Local API has no machine login")
        todo.append("Looking Glass › Settings › SWAG & CrowdSec: fill in the Local API address, machine name and password.")
    if "unifi" in wanted and not settings.unifi_enabled:
        problems.append("UniFi is ticked, but the UniFi controller is not connected")
        todo.append("Looking Glass › Settings › UniFi: connect the controller, or untick UniFi under Settings › Blocking.")
    if settings.quarantine_auto and not blocking.configured(settings, "quarantine"):
        problems.append("automatic quarantine is on, but there is no quarantine alias")
        todo.append("Looking Glass › Settings › Blocking: fill in 'Quarantine alias'.")
    active = await pool.fetchval("SELECT count(*) FROM blocks WHERE status = 'active'")
    if problems:
        check("blocking", "Blocking & quarantine", "action", [], "; ".join(problems) + ".", todo, link="/settings#blocking")
    elif not blocking.configured(settings):
        check("blocking", "Blocking & quarantine", "optional", [], "Not set up. Optional: block an address from an alert, "
              "in OPNsense, CrowdSec and / or UniFi.", link="/settings#blocking")
    else:
        check("blocking", "Blocking & quarantine", "ok", ["API"], f"Blocks go to: {', '.join(wanted)}. Quarantine "
              f"{'ready' if blocking.configured(settings, 'quarantine') else 'not set up (optional)'}. {active} active now.",
              link="/blocks")

    # ---- AI: triage, subscription
    if settings.ai_enabled:
        tr = await ai_triage.state(settings)
        what = str((tr.get("last") or {}).get("what") or "")
        if not tr["enabled"]:
            check("ai_triage", "AI alert triage", "optional", [], "Off. Optional: the AI looks at new alerts by itself and "
                  "writes a verdict.", link="/settings#ai")
        else:
            check("ai_triage", "AI alert triage", "info" if what.startswith("waiting") or "failed" in what else "ok", [],
                  f"{tr['day']} of at most {tr['max_day']} today." + (f" Now: {what}." if what else ""),
                  last_seen=(tr.get("last") or {}).get("at"), link="/usage")
        if ai_subscription.applies(settings):
            sub = await ai_subscription.state(settings)
            if sub.get("error"):
                check("ai_sub", "AI subscription usage", "action", ["internet"], f"Not read: {sub['error']}.",
                      ["OmniRoute › API keys › the key the AI analyst uses: switch on 'Own Cost and Token Usage' and "
                       "'Shared Account Quota'. Not a subscription: Looking Glass › Settings › AI analyst › Subscription: "
                       "show the 5-hour and weekly window = off."], link="/settings#ai")
            elif sub["windows"]:
                check("ai_sub", "AI subscription usage", "info" if sub["paused"] else "ok", [],
                      ", ".join(f"{w['name']} {w['pct']:g}% used" for w in sub["windows"])
                      + (" - automatic AI work is paused." if sub["paused"] else "."), last_seen=sub.get("at"), link="/usage")
            else:
                check("ai_sub", "AI subscription usage", "info", [], "No prices are set, so the 5-hour and weekly window of "
                      "a subscription are shown instead of a cost - but the AI address gives no usage numbers (it is not "
                      "an OmniRoute gateway, or the provider behind it has no such limits).",
                      ["Paying per token: Settings › AI analyst › Price per million tokens. Otherwise set Settings › AI "
                       "analyst › Subscription: show the 5-hour and weekly window to off."], link="/usage")

    # ---- reports: scheduled extra reports, PDF
    try:
        scopes = parse_report_scopes(settings.report_scopes)
    except ValueError as exc:
        scopes = []
        check("scoped_reports", "Scheduled reports per device / network / tag", "action", [], f"The list cannot be read: {exc}",
              link="/settings#reports")
    if scopes:
        mails = [sc["name"] for sc in scopes if sc.get("mail")]
        if mails and not settings.smtp_enabled:
            check("scoped_reports", "Scheduled reports per device / network / tag", "action", [],
                  f"{len(mails)} of them are to be mailed, but mail is not set up.",
                  ["Looking Glass › Settings › Email: fill in the mail server."], link="/settings#email")
        else:
            check("scoped_reports", "Scheduled reports per device / network / tag", "ok", [], f"{len(scopes)} scheduled.",
                  link="/reports")
    font = pdf.find_font(settings.pdf_font_path)
    if str(settings.pdf_font_path or "").strip() and (font is None or font[0] != settings.pdf_font_path.strip()):
        check("pdf", "PDF reports", "action", [], f"The font file {settings.pdf_font_path} does not exist"
              + (" - another font is used." if font else "."), ["Looking Glass › Settings › Export & PDF › PDF: font file: "
              "correct the path (inside the container) or empty it."], link="/settings#export")
    elif font is None:
        check("pdf", "PDF reports", "info", [], "No Unicode font found: PDFs use a built-in font and replace characters "
              "outside Western European text. The Looking Glass image includes DejaVu; running from source, install "
              "fonts-dejavu-core or set Settings › Export & PDF › PDF: font file.", link="/settings#export")
    else:
        check("pdf", "PDF reports", "ok", [], "Font found" + (" - reports are mailed with the PDF attached."
              if settings.pdf_attach_mail and settings.smtp_enabled else "."), link="/settings#export")


def _ago(t: float) -> str:
    m = max(0, int((time.time() - t) / 60))
    return f"{m} min ago" if m < 120 else f"{m // 60} h ago"


def _flag_dropped(checks: list[dict[str, Any]], poller: dict[str, Any], unraid: dict[Any, Any], unifi: dict[str, Any]) -> None:
    """A source that had to leave data out in the last 24 hours (more arrived than a poll can read): not "ok"."""
    now = time.time()

    def flag(c: dict[str, Any], text: str, todo: str | None) -> None:
        if c["status"] == "ok":
            c["status"] = "info"
        c["summary"] += f" ⚠ {text}"
        if todo and todo not in c["todo"]:
            c["todo"].append(todo)

    for c in checks:
        cid = c["id"]
        if cid in DROPPED:
            job, todo = DROPPED[cid]
            d = (poller.get(job) or {}).get("dropped") or {}
            if d and now - (d.get("at") or 0) < 86400:
                times = d.get("times") or 1
                flag(c, f"Data was left out {times}× in 24 hours (last {_ago(d['at'])}): {d.get('what')}.", todo)
        elif cid.startswith("unraid"):
            for name, sec in ((unraid.get(cid[6:]) or {}).get("sections") or {}).items():
                # "warned" = data was left out at that time (a warning without it is a setup hint, shown elsewhere)
                if isinstance(sec, dict) and sec.get("warning") and now - (sec.get("warned") or 0) < 86400:
                    flag(c, f"{name}: {sec['warning']}.", None)
        elif cid == "unifi":
            for name, sec in (unifi.get("sections") or {}).items():
                if isinstance(sec, dict) and sec.get("warning") and now - (sec.get("warned") or 0) < 86400:
                    flag(c, f"{name}: {sec['warning']}.", None)


async def _crowdsec_check(check: Any, own_events: int, own_last: Any) -> None:
    """CrowdSec step by step: the plugin's API (CrowdSec's own detections), the firewall rules that use the CrowdSec
    aliases (Settings › OPNsense › Blocklist aliases), the addresses in those tables (filled by the firewall bouncer,
    mostly with the community blocklist), the packets the rules blocked and the logged blocks."""
    st = await db.get_snapshot("crowdsec_status") or {}
    bls = await db.get_snapshot("blocklists")
    bl = (bls.get("crowdsec") if isinstance(bls, dict) else None) or {}
    errors = bl.get("errors") or {}
    labels = await db.get_snapshot("rule_labels") or {}
    # rules found by alias; without the rule list (no privilege): the plugin's rules by name
    rules = [r.get("rule", "") for r in bl.get("rules") or []]
    named = sorted({d for d in (labels.values() if isinstance(labels, dict) else []) if str(d).startswith("CrowdSec (")})
    fw = await db.pool().fetchrow(
        "SELECT count(*) n, count(*) FILTER (WHERE lower(data->>'blocklist') = 'crowdsec' OR data->>'label' LIKE 'CrowdSec (%') cs, "
        "count(*) FILTER (WHERE action IN ('block', 'drop') AND coalesce(data->>'label', '') IN ('', 'block rule')) unnamed "
        "FROM events WHERE source = 'firewall' AND ts > now() - interval '24 hours'")
    size, packets, aliases = bl.get("size"), bl.get("packets"), ", ".join(bl.get("aliases") or [])
    if bls is None:
        rules_txt = "not read yet"
    elif not bl:
        rules_txt = "no line named CrowdSec under Settings › OPNsense › Blocklist aliases"
    elif "rules" in errors:
        rules_txt = (", ".join(named) if named else "none of the plugin's 'CrowdSec (...)' rules by name") + \
            f" (the rule list itself is not readable: HTTP {errors['rules']})"
    else:
        rules_txt = f"{len(rules)} rule(s) use {aliases}" + (f", {packets:,} packets blocked since the rules were loaded"
                                                             if isinstance(packets, int) else "")
    lines = [f"CrowdSec's own detections (API): {st.get('alerts', '?')} alerts, {st.get('decisions', '?')} active decisions "
             "- the scenarios list in OPNsense is what CrowdSec watches for, these are what it actually caught.",
             "Firewall rules: " + rules_txt,
             "Blocklist tables: " + (f"{size:,} addresses" if isinstance(size, int) else
                                     f"not readable (HTTP {errors['sizes']})" if "sizes" in errors else "not read yet"),
             f"Firewall log, 24 hours: {fw['cs']:,} blocks by these rules (of {fw['n']:,} firewall lines)"]
    todo: list[str] = []
    if bl and "rules" not in errors and not rules and not named:
        todo.append(f"No active firewall rule uses {aliases}: OPNsense › Services › CrowdSec › Settings - turn on 'Enable "
                    "Remediation Component (IPS)' and 'Create blocklist rules', Apply. If the plugin renamed its aliases: "
                    "Settings › OPNsense › Blocklist aliases.")
    if errors.get("rules") == 403:
        todo.append(f"{PRIV}: add 'Diagnostics: Firewall statistics' to the API user, so the rules using the aliases and "
                    "their blocked packets can be read.")
    if errors.get("sizes") == 403:
        todo.append(f"{PRIV}: add 'Firewall: Alias: Edit' to the API user, so the blocklist size can be read.")
    elif size == 0 and bl.get("tables"):
        todo.append("The blocklist tables are empty, so the rules block nothing: OPNsense › Services › CrowdSec › "
                    "Overview › Bouncers must list the firewall bouncer as valid with a recent 'Last API pull'. A new "
                    "installation gets the community blocklist only some time after it registered.")
    elif bl and "sizes" not in errors and not bl.get("tables"):
        todo.append(f"OPNsense has no pf table matching {aliases}: the firewall bouncer is not running (Services › "
                    "CrowdSec › Settings › 'Enable Remediation Component (IPS)'), or the aliases were renamed - then "
                    "Settings › OPNsense › Blocklist aliases.")
    if (rules or named) and size and not fw["cs"]:
        if not fw["n"]:
            todo.append("No firewall log arrives at all: set up the firewall log (syslog or 'Pull firewall log via API').")
        else:
            todo.append("No blocks by these rules were logged (the packet counter above counts them anyway): Services › "
                        "CrowdSec › Settings › 'Enable log for rules', Apply - rules of your own: their 'Log' option. Then "
                        "check Firewall › Log Files › Live View.")
            if fw["unnamed"]:
                todo.append(f"{fw['unnamed']:,} blocked lines in 24 hours have no rule name: the rule names are read from "
                            f"the API every 10 minutes - if this stays, add 'Diagnostics: Firewall sessions' to the API user ({PRIV}).")
    check("crowdsec", "CrowdSec", "action" if todo else "ok", ["API"], " · ".join(lines), todo,
          count=own_events + fw["cs"], last_seen=own_last, link="/dash/threats#crowdsec")


async def _swag_checks(settings: Settings, check: Any, n: Any, last: Any) -> None:
    """SWAG's log folder (swag.py) and CrowdSec's Local API (crowdsec_lapi.py)."""
    pool = db.pool()
    st = await db.get_snapshot("swag:status") or {}
    if not settings.swag_enabled:
        check("swag", "SWAG (nginx + fail2ban)", "optional", [], "Not configured. Optional: the requests, errors, CrowdSec "
              "bouncer / WAF blocks and fail2ban bans of a SWAG reverse proxy on your Docker host.",
              ["Docker host (Unraid: Docker tab › Looking Glass › Edit › Add another Path): container path /swag/log, host "
               "path SWAG's log folder (e.g. /mnt/user/appdata/swag/log), access mode Read Only. Apply.",
               "Looking Glass › Settings › SWAG & CrowdSec › SWAG log folder: /swag/log, then Test connection and Save."],
              link="/settings#swag")
    elif not st:
        check("swag", "SWAG (nginx + fail2ban)", "info", ["log files"], "Starting…", link="/dash/swag")
    elif not st.get("dir_ok"):
        check("swag", "SWAG (nginx + fail2ban)", "action", ["log files"], st.get("error") or "Log folder not found.",
              ["Mount SWAG's log folder into the Looking Glass container (read only) at the path entered under Looking "
               "Glass › Settings › SWAG & CrowdSec, then restart the container."], link="/settings#swag")
    else:
        files = st.get("files") or {}
        bad = {rel: f["error"] for rel, f in files.items() if f.get("error") and f["error"] != "not found"}
        missing = [rel for rel, f in files.items() if f.get("error") == "not found"]
        reading = len(files) - len(bad) - len(missing)
        counts = await pool.fetchrow(
            "SELECT count(*) FILTER (WHERE source = 'nginx' AND program = 'swag') web, count(*) FILTER (WHERE source = 'fail2ban') f2b, "
            "count(*) FILTER (WHERE data->>'honeypot' = 'true') hp, max(ts) last FROM events "
            "WHERE source IN ('nginx', 'fail2ban') AND (program = 'swag' OR source = 'fail2ban') AND ts > now() - interval '24 hours'")
        todo = [f"{rel}: {err}" for rel, err in bad.items()]
        todo += [f"{p}: not found in {st.get('dir')} (yet) - check the file name under Looking Glass › Settings › SWAG & CrowdSec"
                 for p in missing]
        summary = (f"Reading {reading} log file(s) from {st.get('dir')}: {counts['web']:,} nginx and "
                   f"{counts['f2b']:,} fail2ban events in 24 hours" + (f", {counts['hp']:,} honeypot hits" if counts["hp"] else "") + ".")
        hp = st.get("honeypot") or {}
        for f, c in (hp.get("conf") or {}).items():
            if c.get("error"):
                todo.append(f"Honeypot config {f}: {c['error']} - on Unraid: Docker tab › Looking Glass › Edit › Add another "
                            "Path: container path /swag/nginx, host path /mnt/user/appdata/swag/nginx, Read Only")
            else:
                summary += f" Honeypot: {c.get('traps', 0)} trap location(s) from {f}."
        if not settings.swag_honeypot.strip() and not settings.swag_honeypot_conf.strip():
            summary += (" No honeypot set (optional): Settings › SWAG & CrowdSec › Honeypot, or Honeypot from nginx config "
                        "for your trap locations file.")
        check("swag", "SWAG (nginx + fail2ban)", "action" if bad or not reading else "info" if missing else "ok",
              ["log files"], summary, todo, count=counts["web"] + counts["f2b"],
              last_seen=counts["last"].isoformat() if counts["last"] else None, link="/dash/swag")

    cs = await db.get_snapshot("crowdsec_lapi:status") or {}
    if not settings.crowdsec_lapi_enabled:
        check("crowdsec_lapi", "CrowdSec (Docker)", "optional", [], "Not configured. Optional: alerts, decisions, AppSec (WAF) "
              "and metrics of a CrowdSec container, e.g. the one protecting SWAG.",
              ["Shell on the Docker host: docker exec crowdsec cscli machines add lookingglass --password '<long password>' -f /dev/null",
               "Optional, same shell: docker exec crowdsec cscli bouncers add lookingglass (copy the key it prints)",
               "Looking Glass › Settings › SWAG & CrowdSec: Local API URL (http://crowdsec:8080 on the same Docker network), "
               "machine name + password, optionally the bouncer key; Test connection, Save."], link="/settings#swag")
        return
    if not cs:
        check("crowdsec_lapi", "CrowdSec (Docker)", "info", ["API"], "Connecting…", link="/dash/swag#crowdsec")
        return
    parts = cs.get("parts") or {}
    if cs.get("ok") is False:
        check("crowdsec_lapi", "CrowdSec (Docker)", "action", ["API"], f"Not working: {cs.get('error')}",
              ["Looking Glass › Settings › SWAG & CrowdSec: check URL, machine login and bouncer key with Test connection.",
               "The CrowdSec container must be reachable from Looking Glass: the same Docker network (http://crowdsec:8080) "
               "or the host's IP address and the port mapped to 8080."], link="/settings#swag")
        return
    lines, todo = [], []
    if "machine" in parts:
        lines.append(f"alerts via machine login ({parts['machine'].get('alerts', 0)} in the last poll)")
    else:
        todo.append("For alerts with all details: a machine login (cscli machines add lookingglass …) under Looking Glass › "
                    "Settings › SWAG & CrowdSec.")
    if (b := parts.get("bouncer")) and b.get("ok"):
        lines.append(f"{b.get('decisions', 0):,} active decisions incl. lists ({', '.join(f'{k} {v:,}' for k, v in (b.get('origins') or {}).items())})")
    elif b:
        todo.append(f"Bouncer key: {b.get('error')}")
    met = await db.get_snapshot("crowdsec_lapi_metrics") or {}
    if (m := parts.get("metrics")) and m.get("ok"):
        acq = [a.get("source") for a in met.get("acquisition") or []]
        lines.append(f"metrics: reads {len(acq)} source(s)")
        if settings.swag_enabled and not any("access" in str(a) or "nginx" in str(a) for a in acq):
            todo.append("CrowdSec does not seem to read SWAG's nginx logs: mount SWAG's log folder into the CrowdSec container "
                        "and add it to its acquis.yaml (labels type: nginx).")
        if settings.swag_enabled and not met.get("bouncers"):
            todo.append("No bouncer asked CrowdSec for decisions yet - is SWAG's crowdsec mod set up (CROWDSEC_API_KEY, CROWDSEC_LAPI)?")
    elif m:
        todo.append(f"Metrics: {m.get('error')}")
    check("crowdsec_lapi", "CrowdSec (Docker)", "info" if todo else "ok", ["API"], "Connected: " + "; ".join(lines) + ".",
          todo, count=n("crowdsec"), last_seen=last("crowdsec"), link="/dash/swag#crowdsec")
