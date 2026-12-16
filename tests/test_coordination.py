"""Devices acting together (coordination.py), risky services (services.py) and the newer single rules
(slow scan, exposed service, decoy accounts)."""
import asyncio
import os
from datetime import datetime, timedelta, timezone

import pytest

from lookingglass import app_config, db
from lookingglass.behavior import clean_limits
from lookingglass.config import Settings
from lookingglass.detections import DetectionEngine, raise_alert
from lookingglass.parsers.common import event
from lookingglass.services import ServiceWatch, check_extra, parse_extra, website_visit

DSN = os.environ.get("TEST_DATABASE_URL")
NOW = datetime.now(timezone.utc)
NETS = "192.168.0.0/16"


def ev(source, minutes=1, **kw):
    return event(NOW - timedelta(minutes=minutes), source, severity=5, **kw)


async def alerts(pool, rule):
    return [dict(r) for r in await pool.fetch(
        "SELECT title, severity, status, host(src_ip) ip, host(dst_ip) dst, description, data FROM alerts "
        "WHERE rule = $1 ORDER BY id", rule)]


async def reset(pool):
    await pool.execute("TRUNCATE events, event_uids, alerts, devices")
    await pool.execute("DELETE FROM kv WHERE key LIKE 'wm:%'")


def run(main):
    async def wrapped():
        await db.connect(DSN)
        try:
            await reset(db.pool())
            await main(db.pool())
            await reset(db.pool())
        finally:
            await db.close()
    asyncio.run(wrapped())


# ------------------------------------------------------------------------------------------------- no database ---
def test_service_lists_and_settings():
    s = Settings()
    watch = ServiceWatch(s, lambda ip: True)
    table = watch.table()
    assert ServiceWatch.lookup(table, "abc-def.trycloudflare.com")[:2] == ("tunnels", "Cloudflare Tunnel")
    assert ServiceWatch.lookup(table, "x1y2.oast.fun")[0] == "oast"
    assert ServiceWatch.lookup(table, "api.telegram.org")[0] == "exfil"
    assert ServiceWatch.lookup(table, "relay-1.net.anydesk.com")[:2] == ("remote_access", "AnyDesk")
    assert ServiceWatch.lookup(table, "mozilla.cloudflare-dns.com")[0] == "doh"
    assert ServiceWatch.lookup(table, "www.example.com") is None and ServiceWatch.lookup(table, "telegram.org") is None
    # the vendor's website is not the tool
    assert website_visit("www.teamviewer.com", "teamviewer.com") and website_visit("ngrok.com", "ngrok.com")
    assert not website_visit("router7.teamviewer.com", "teamviewer.com")
    assert not website_visit("api.telegram.org", "api.telegram.org")
    # kinds can be switched off, own names added
    s2 = Settings(svc_kinds="oast", svc_extra="remote_access: support.example.com\noast: probe.example")
    t2 = ServiceWatch(s2, lambda ip: True).table()
    assert ServiceWatch.lookup(t2, "a.probe.example")[0] == "oast" and ServiceWatch.lookup(t2, "x.ngrok.io") is None
    assert ServiceWatch.lookup(t2, "support.example.com") is None  # remote_access is off
    assert ServiceWatch(Settings(svc_enabled=False), lambda ip: True).table() == {}
    assert parse_extra("tunnels: *.my.tunnel, nonsense, doh: dns.example.") == {"tunnels": ["my.tunnel"], "doh": ["dns.example"]}
    check_extra("tunnels: a.example\n\nremote_access: b.example")
    with pytest.raises(ValueError):
        check_extra("vpn: a.example")
    # the settings page validates both new free-text fields, and every default passes its own validation
    fields = app_config.BY_KEY
    with pytest.raises(app_config.SettingsError):
        app_config._coerce(fields["svc_extra"], "whatever: x")
    with pytest.raises(app_config.SettingsError):
        app_config._coerce(fields["exposed_ports"], "rdp")
    for key in ("svc_kinds", "coord_rules", "exposed_ports", "svc_extra", "coord_min_devices", "slow_scan_targets"):
        assert app_config._coerce(fields[key], getattr(s, key)) == getattr(s, key)
    # per-device settings
    assert clean_limits({"risky_services": "silent", "coordination": "off"}) == {"risky_services": "silent", "coordination": "off"}
    with pytest.raises(ValueError):
        clean_limits({"coordination": "silent"})


def test_every_new_rule_can_be_filtered():
    from lookingglass import alert_filters, coordination, services
    for rule in (*coordination.RULES, *services.RULES, "slow_scan", "exposed_service", "canary_user"):
        assert rule in alert_filters.RULE_NAMES, rule


# --------------------------------------------------------------------------------------------------- database ---
@pytest.mark.skipif(not DSN, reason="TEST_DATABASE_URL not set")
def test_risky_services():
    async def main(pool):
        await pool.execute("INSERT INTO devices (mac, ip, hostname, limits) VALUES "
                           "('aa:aa:aa:aa:aa:01', '192.168.1.71', 'dev-pc', '{\"risky_services\": \"off\"}'), "
                           "('aa:aa:aa:aa:aa:02', '192.168.1.72', 'nas', '{\"risky_services\": \"silent\"}')")
        await db.copy_events([
            ev("unbound", 5, action="query", src_ip="192.168.1.50", domain="api.honeygain.com"),          # proxyware
            ev("unbound", 5, action="query", src_ip="192.168.1.50", domain="www.honeygain.com"),          # the website
            ev("unbound", 5, action="query", src_ip="192.168.1.51", domain="x7.trycloudflare.com"),       # tunnel
            ev("unbound", 5, action="query", src_ip="192.168.1.52", domain="c1a2b3.oast.live"),           # exploit worked
            ev("unbound", 5, action="query", src_ip="192.168.1.53", domain="api.telegram.org"),           # bot API
            ev("unbound", 5, action="query", src_ip="192.168.1.53", domain="api.ipify.org"),              # alone: nothing
            ev("unbound", 5, action="query", src_ip="192.168.1.54", domain="relay-7.net.anydesk.com"),
            ev("unbound", 5, action="block", src_ip="192.168.1.55", domain="dns.google"),                 # DoH, blocked
            ev("firewall", 5, action="pass", src_ip="192.168.1.56", dst_ip="1.1.1.1", dst_port=443, proto="tcp"),
            ev("firewall", 5, action="pass", src_ip="192.168.1.56", dst_ip="1.1.1.1", dst_port=80, proto="tcp"),
            ev("unbound", 5, action="query", src_ip="192.168.1.60", domain="tunnel.eu.ngrok.com"),        # allowed device
            ev("unbound", 5, action="query", src_ip="192.168.1.61", domain="paste.ee"),                   # allowed name
            ev("unbound", 5, action="query", src_ip="192.168.1.71", domain="x.ngrok.io"),                 # device: off
            ev("unbound", 5, action="query", src_ip="192.168.1.72", domain="y.ngrok.io"),                 # device: silent
            ev("unbound", 5, action="query", src_ip="203.0.113.5", domain="z.ngrok.io"),                  # not ours
            ev("nginx", 5, action="http_200", src_ip="192.168.1.62", domain="pastebin.com"),              # a site we serve
        ])
        eng = DetectionEngine(Settings(internal_networks=NETS, svc_allow="192.168.1.60", svc_allow_domains="paste.ee"))
        await eng.risky_services()
        px = await alerts(pool, "proxyware")
        assert [(a["ip"], a["severity"]) for a in px] == [("192.168.1.50", "medium")] and "Honeygain" in px[0]["title"]
        assert px[0]["data"]["domains"] == ["api.honeygain.com"]
        tun = {a["ip"]: a for a in await alerts(pool, "tunnel_service")}
        assert set(tun) == {"192.168.1.51", "192.168.1.72"}
        assert tun["192.168.1.51"]["status"] == "open" and tun["192.168.1.72"]["status"] == "closed"  # silent
        oast = await alerts(pool, "oast_callback")
        assert [(a["ip"], a["severity"]) for a in oast] == [("192.168.1.52", "high")]
        ex = await alerts(pool, "exfil_service")
        assert [a["ip"] for a in ex] == ["192.168.1.53"] and "Telegram" in ex[0]["title"]
        assert [a["ip"] for a in await alerts(pool, "remote_access_tool")] == ["192.168.1.54"]
        doh = {a["ip"]: a for a in await alerts(pool, "doh_bypass")}
        assert set(doh) == {"192.168.1.55", "192.168.1.56"}
        assert doh["192.168.1.55"]["data"].get("blocked") and "1.1.1.1:443" in doh["192.168.1.56"]["description"]
        # everything off: nothing, and the watermark still moves
        await pool.execute("TRUNCATE alerts")
        await db.kv_set("wm:services", 0)
        await DetectionEngine(Settings(internal_networks=NETS, svc_enabled=False)).risky_services()
        assert not await pool.fetchval("SELECT count(*) FROM alerts")
        assert await db.kv_get("wm:services") == await pool.fetchval("SELECT max(id) FROM events")
    run(main)


@pytest.mark.skipif(not DSN, reason="TEST_DATABASE_URL not set")
def test_devices_acting_together():
    async def main(pool):
        s = Settings(internal_networks=NETS)
        eng = DetectionEngine(s)
        co = eng.coordination
        bad = "203.0.113.66"
        # --- shared destination: two devices with a threat alert about the same address; a third one is excluded
        for ip in ("192.168.1.10", "192.168.1.11", "192.168.1.99"):
            await raise_alert("threat_feed", "high", f"{ip} connected to a listed address", f"feed:{ip}", src_ip=ip, dst_ip=bad)
        await raise_alert("threat_feed", "high", "other", "feed:x", src_ip="192.168.1.12", dst_ip="203.0.113.67")
        s.coord_exclude = "192.168.1.99"
        await co.shared_destination()
        sd = await alerts(pool, "shared_destination")
        assert len(sd) == 1 and sd[0]["dst"] == bad and sd[0]["severity"] == "high"
        assert sd[0]["data"]["devices"] == ["192.168.1.10", "192.168.1.11"]
        # --- the same thing at once: two scanners = medium, a third makes it high; mining on two devices = high at once
        for ip in ("192.168.1.20", "192.168.1.21"):
            await raise_alert("port_scan", "medium", f"Internal port scan from {ip}", f"port_scan:{ip}", src_ip=ip)
            await raise_alert("crypto_mining", "high", f"Crypto mining: {ip}", f"mining:{ip}", src_ip=ip)
        await raise_alert("port_scan", "low", "External port scan", "port_scan:ext", src_ip="198.51.100.1")
        await co.coordinated_activity()
        ca = {a["data"]["rule"]: a for a in await alerts(pool, "coordinated_activity")}
        assert ca["port_scan"]["severity"] == "medium" and ca["crypto_mining"]["severity"] == "high"
        assert ca["port_scan"]["data"]["devices"] == ["192.168.1.20", "192.168.1.21"]  # not the internet scanner
        await raise_alert("port_scan", "medium", "Internal port scan from 192.168.1.22", "port_scan:192.168.1.22",
                          src_ip="192.168.1.22")
        await co.coordinated_activity()
        ca = {a["data"]["rule"]: a for a in await alerts(pool, "coordinated_activity")}
        assert ca["port_scan"]["severity"] == "high" and "3 devices" in ca["port_scan"]["title"]
        # a group needs 4 devices: nothing
        await pool.execute("DELETE FROM alerts WHERE rule = 'coordinated_activity'")
        s.coord_min_devices = 4
        await co.coordinated_activity()
        assert not await alerts(pool, "coordinated_activity")
        s.coord_min_devices = 2
        # one check switched off
        s.coord_rules = "shared_destination"
        await co.coordinated_activity()
        assert not await alerts(pool, "coordinated_activity")
        s.coord_rules = Settings().coord_rules

        # --- spread: .10 (flagged above) opens SMB to .30 (allowed), and .30 raises a sign afterwards
        await db.copy_events([
            ev("firewall", 30, action="pass", src_ip="192.168.1.10", dst_ip="192.168.1.30", dst_port=445, data={"tcpflags": "S"}),
            # .11 only got blocked towards .31: no spread
            ev("firewall", 30, action="block", src_ip="192.168.1.11", dst_ip="192.168.1.31", dst_port=445, data={"tcpflags": "S"}),
        ])
        await raise_alert("dns_dga", "medium", "Possible DGA from 192.168.1.30", "dns_dga:192.168.1.30", src_ip="192.168.1.30")
        await raise_alert("dns_dga", "medium", "Possible DGA from 192.168.1.31", "dns_dga:192.168.1.31", src_ip="192.168.1.31")
        await co.infection_spread()
        sp = await alerts(pool, "infection_spread")
        assert [(a["ip"], a["dst"], a["severity"]) for a in sp] == [("192.168.1.10", "192.168.1.30", "high")]
        assert "445 (SMB)" in sp[0]["description"]

        # --- a device with signs of compromise logs in to the firewall; a clean one does not alert
        await db.copy_events([
            ev("auth", 2, host="opn", program="sshd", action="login_success", src_ip="192.168.1.10", username="root"),
            ev("auth", 2, host="opn", program="sshd", action="login_success", src_ip="192.168.1.40", username="root"),
        ])
        await db.kv_set("wm:comp_login", 0)
        await eng.compromised_logins()
        cl = await alerts(pool, "compromised_login")
        assert [(a["ip"], a["severity"]) for a in cl] == [("192.168.1.10", "high")] and "threat_feed" in cl[0]["description"]

        # --- defense impairment: that login is followed by config changes from the same address and Suricata stopping
        await db.copy_events([ev("audit", 1, host="opn", action="config_change", src_ip="192.168.1.10", username="root",
                                 message="user root changed /firewall_rules.php",
                                 data={"config": {"label": "firewall rules", "area": "filter"}})])
        await raise_alert("service_stopped", "medium", "Service 'suricata' is not running", "svc:suricata")
        await raise_alert("service_stopped", "low", "Service 'ntpd' is not running", "svc:ntpd")
        await co.defense_impairment()
        di = await alerts(pool, "defense_impairment")
        assert len(di) == 1 and di[0]["ip"] == "192.168.1.10" and di[0]["severity"] == "critical"  # high + both kinds
        assert "firewall rules" in di[0]["title"] and "suricata" in di[0]["title"] and "ntpd" not in di[0]["title"]

        # --- failed logins on two systems from one device inside
        await db.copy_events(
            [ev("auth", 5, host="opn", action="login_failed", src_ip="192.168.1.45", username="admin") for _ in range(3)]
            + [ev("auth", 4, host="Tower", action="login_failed", src_ip="192.168.1.45", username="root") for _ in range(2)]
            + [ev("auth", 4, host="Tower", action="login_failed", src_ip="192.168.1.46", username="root") for _ in range(6)]
            + [ev("auth", 4, host="opn", action="login_failed", src_ip="203.0.113.9", username="a") for _ in range(3)]
            + [ev("auth", 4, host="Tower", action="login_failed", src_ip="203.0.113.9", username="a") for _ in range(3)])
        await co.cross_system_login()
        xl = await alerts(pool, "cross_system_login")
        assert [(a["ip"], a["severity"]) for a in xl] == [("192.168.1.45", "medium")] and "2 systems" in xl[0]["title"]
    run(main)


@pytest.mark.skipif(not DSN, reason="TEST_DATABASE_URL not set")
def test_internal_pivot():
    async def main(pool):
        attacker, visitor = "198.51.100.7", "198.51.100.8"
        nginx = lambda ip, path, tags: ev("nginx", 40, action="http_200", src_ip=ip, domain="cloud.example.com",  # noqa: E731
                                          message=f"GET {path}", data={"path": path, "tags": tags})
        await db.copy_events([
            # .20 has talked SSH to .2 for days (its backup target)
            event(NOW - timedelta(days=2), "firewall", severity=5, action="pass", src_ip="192.168.1.20", dst_ip="192.168.2.2",
                  dst_port=22, data={"tcpflags": "S"}),
            nginx(attacker, "/?x=${jndi:ldap://e}", ["rce"]), nginx(visitor, "/", []),
            ev("firewall", 40, action="pass", src_ip=attacker, dst_ip="192.168.1.20", dst_port=443, direction="in", data={"tcpflags": "S"}),
            ev("firewall", 40, action="pass", src_ip=visitor, dst_ip="192.168.1.21", dst_port=443, direction="in", data={"tcpflags": "S"}),
            # afterwards .20 opens SMB / RDP to hosts it never contacted, and its usual SSH
            ev("firewall", 10, action="pass", src_ip="192.168.1.20", dst_ip="192.168.2.5", dst_port=445, data={"tcpflags": "S"}),
            ev("firewall", 9, action="block", src_ip="192.168.1.20", dst_ip="192.168.2.6", dst_port=3389, data={"tcpflags": "S"}),
            ev("firewall", 8, action="pass", src_ip="192.168.1.20", dst_ip="192.168.2.2", dst_port=22, data={"tcpflags": "S"}),
            # .21 does the same after an ordinary visitor: no attacker, no alert
            ev("firewall", 10, action="pass", src_ip="192.168.1.21", dst_ip="192.168.2.5", dst_port=445, data={"tcpflags": "S"}),
        ])
        eng = DetectionEngine(Settings(internal_networks=NETS))
        await eng.coordination.internal_pivot()
        pv = await alerts(pool, "internal_pivot")
        assert len(pv) == 1 and (pv[0]["ip"], pv[0]["dst"]) == ("192.168.1.20", attacker)
        assert pv[0]["severity"] == "critical"  # high + allowed
        assert pv[0]["data"]["targets"] == ["192.168.2.5", "192.168.2.6"] and "RDP, SMB" in pv[0]["title"]
    run(main)


@pytest.mark.skipif(not DSN, reason="TEST_DATABASE_URL not set")
def test_coordinated_beaconing():
    async def main(pool):
        evs = []
        # three devices of two makes check in with one address every 5 minutes; nobody else uses it
        for ip in ("192.168.1.80", "192.168.1.81", "192.168.1.82"):
            evs += [event(NOW - timedelta(minutes=5 * i), "firewall", severity=5, action="pass", src_ip=ip,
                          dst_ip="203.0.113.200", dst_port=8443) for i in range(40)]
        # three cameras of one make and their cloud: the maker's service
        for ip in ("192.168.1.90", "192.168.1.91", "192.168.1.92"):
            evs += [event(NOW - timedelta(minutes=5 * i), "firewall", severity=5, action="pass", src_ip=ip,
                          dst_ip="203.0.113.210", dst_port=443) for i in range(40)]
        await db.copy_events(evs)
        await pool.execute(
            "INSERT INTO devices (mac, ip, vendor) VALUES ('aa:00:00:00:00:80', '192.168.1.80', 'Acme TV'), "
            "('aa:00:00:00:00:81', '192.168.1.81', 'Other Corp'), ('aa:00:00:00:00:82', '192.168.1.82', 'Acme TV'), "
            "('aa:00:00:00:00:90', '192.168.1.90', 'CamCo'), ('aa:00:00:00:00:91', '192.168.1.91', 'CamCo'), "
            "('aa:00:00:00:00:92', '192.168.1.92', 'CamCo')")
        eng = DetectionEngine(Settings(internal_networks=NETS))
        await eng.beaconing()
        cb = await alerts(pool, "coordinated_beaconing")
        assert [a["dst"] for a in cb] == ["203.0.113.200"] and cb[0]["severity"] == "medium"  # low + different makes
        assert cb[0]["data"]["devices"] == ["192.168.1.80", "192.168.1.81", "192.168.1.82"] and "every 5 min" in cb[0]["title"]
        assert not await alerts(pool, "beaconing")  # three devices use it: the single-device rule stays quiet
    run(main)


@pytest.mark.skipif(not DSN, reason="TEST_DATABASE_URL not set")
def test_slow_scan_exposed_service_and_decoy_account():
    async def main(pool):
        evs = []
        # .50: 60 blocked host:port targets on 6 internal hosts, a few per hour over 10 hours - never 15 ports in 10 min
        for i in range(60):
            evs.append(event(NOW - timedelta(minutes=10 * i + 5), "firewall", severity=5, action="block",
                             src_ip="192.168.1.50", dst_ip=f"192.168.2.{10 + i % 6}", dst_port=1000 + i, data={"tcpflags": "S"}))
        # .51 retries one blocked port on one host all day; .52 only sends discovery broadcasts
        for i in range(60):
            evs.append(event(NOW - timedelta(minutes=10 * i + 5), "firewall", severity=5, action="block",
                             src_ip="192.168.1.51", dst_ip="192.168.2.10", dst_port=9100, data={"tcpflags": "S"}))
            evs.append(event(NOW - timedelta(minutes=10 * i + 5), "firewall", severity=5, action="block",
                             src_ip="192.168.1.52", dst_ip=f"192.168.{2 + i}.255", dst_port=137))
        evs += [
            # the internet reaches RDP and Redis; a web server and an outbound session are fine
            ev("firewall", 5, action="pass", direction="in", src_ip="198.51.100.30", dst_ip="192.168.1.20", dst_port=3389,
               data={"tcpflags": "S", "label": "nat rdp"}),
            ev("firewall", 5, action="pass", direction="in", src_ip="198.51.100.31", dst_ip="192.168.1.20", dst_port=3389, data={"tcpflags": "S"}),
            ev("firewall", 5, action="pass", direction="in", src_ip="198.51.100.30", dst_ip="192.168.1.21", dst_port=6379, data={"tcpflags": "S"}),
            ev("firewall", 5, action="pass", direction="in", src_ip="198.51.100.30", dst_ip="192.168.1.22", dst_port=443, data={"tcpflags": "S"}),
            ev("firewall", 5, action="pass", direction="in", src_ip="192.168.1.5", dst_ip="192.168.1.20", dst_port=3389, data={"tcpflags": "S"}),
            ev("firewall", 5, action="block", direction="in", src_ip="198.51.100.30", dst_ip="192.168.1.23", dst_port=445, data={"tcpflags": "S"}),
            # decoy account: tried from inside, tried from the internet (ignored), and one that worked
            ev("auth", 3, host="Tower", program="webGUI", action="login_failed", src_ip="192.168.1.60", username="Svc_Backup"),
            ev("auth", 3, host="opn", program="sshd", action="login_failed", src_ip="203.0.113.40", username="svc_backup"),
            ev("auth", 3, host="opn", program="sshd", action="login_success", src_ip="203.0.113.41", username="svc_backup"),
            ev("auth", 3, host="opn", program="sshd", action="login_failed", src_ip="192.168.1.61", username="root"),
        ]
        await db.copy_events(evs)
        for wm in ("exposed", "canary_user"):
            await db.kv_set(f"wm:{wm}", 0)
        eng = DetectionEngine(Settings(internal_networks=NETS, canary_users="svc_backup", exposed_ignore="192.168.1.21:6379"))
        await eng.slow_scan()
        ss = await alerts(pool, "slow_scan")
        assert [(a["ip"], a["severity"]) for a in ss] == [("192.168.1.50", "medium")] and "60 blocked targets" in ss[0]["title"]
        await eng.exposed_services()
        ex = await alerts(pool, "exposed_service")
        assert [(a["dst"], a["severity"]) for a in ex] == [("192.168.1.20", "medium")]
        assert "RDP" in ex[0]["title"] and "nat rdp" in ex[0]["description"] and "2 internet address" in ex[0]["description"]
        await eng.canary_users()
        cu = {a["ip"]: a for a in await alerts(pool, "canary_user")}
        assert set(cu) == {"192.168.1.60", "203.0.113.41"}
        assert cu["192.168.1.60"]["severity"] == "high" and cu["203.0.113.41"]["severity"] == "critical"
        # off switches
        await pool.execute("TRUNCATE alerts")
        for wm in ("exposed", "canary_user"):
            await db.kv_set(f"wm:{wm}", 0)
        off = DetectionEngine(Settings(internal_networks=NETS, slow_scan_targets=0, exposed_ports="", canary_users=""))
        for rule in (off.slow_scan, off.exposed_services, off.canary_users):
            await rule()
        assert not await pool.fetchval("SELECT count(*) FROM alerts")
    run(main)


@pytest.mark.skipif(not DSN, reason="TEST_DATABASE_URL not set")
def test_new_rules_join_attack_chains():
    async def main(pool):
        # residential proxy software (threat sign) + a reverse tunnel (C2) + a slow scan (spreading) on one device
        ip = "192.168.1.70"
        await raise_alert("proxyware", "medium", f"proxyware {ip}", f"p:{ip}", src_ip=ip)
        await raise_alert("tunnel_service", "medium", f"tunnel {ip}", f"t:{ip}", src_ip=ip)
        await raise_alert("slow_scan", "medium", f"slow scan {ip}", f"s:{ip}", src_ip=ip)
        # encrypted DNS + a remote access tool only: weak signs, no chain
        await raise_alert("doh_bypass", "low", "doh", "d:x", src_ip="192.168.1.71")
        await raise_alert("remote_access_tool", "low", "rat", "r:x", src_ip="192.168.1.71")
        eng = DetectionEngine(Settings(internal_networks=NETS))
        await eng.attack_chains()
        ch = await alerts(pool, "attack_chain")
        assert [a["ip"] for a in ch] == [ip] and ch[0]["severity"] == "critical"
        assert ch[0]["data"]["stages"] == ["Threat sign", "Command & control", "Spreading / theft"]
    run(main)
