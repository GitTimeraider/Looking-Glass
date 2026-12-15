import asyncio
import os
import random
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from lookingglass import db
from lookingglass.behavior import Behavior, Matcher, clean_limits, learned_baseline
from lookingglass.config import Settings
from lookingglass.detections import DetectionEngine, evidence, raise_alert
from lookingglass.intel import (Intel, describe_rule, dns_redirects, exposure_changes, nat_redirects, opens_inbound, parse_canaries,
                               parse_feed)
from lookingglass.mlforest import SubspaceForest
from lookingglass.parsers.common import event

DSN = os.environ.get("TEST_DATABASE_URL")
NOW = datetime.now(timezone.utc)
needs_db = pytest.mark.skipif(not DSN, reason="TEST_DATABASE_URL not set")


# ------------------------------------------------------------------ units ---
def test_subspace_forest_finds_single_feature_and_combination_outliers():
    r = random.Random(3)
    rows = [[r.gauss(0, 1) for _ in range(8)] for _ in range(2000)]
    f = SubspaceForest().fit(rows)
    ref = sorted(f.score(x) for x in rows)
    cut = ref[int(0.998 * len(ref))]
    # (one feature far beyond the training range only scores like the most extreme training points - the forest
    # saturates there; behavior.ml therefore also accepts a large deviation on its own)
    assert f.score([5, -5, 0, 0, 0, 0, 0, 0]) > cut      # an odd combination
    assert f.score([0.1] * 8) < cut
    assert set(f.explain([0, 0, 0, 0, 0, 12, 0, 0])) & {5}


def test_matcher_and_canaries():
    m = Matcher("192.168.1.10, 10.0.0.0/8; AA:BB:CC:DD:EE:FF\n2001:db8::/32")
    assert m.match("192.168.1.10") and m.match("10.1.2.3") and m.match("aa:bb:cc:dd:ee:ff") and m.match("2001:db8::1")
    assert not m.match("192.168.1.11", None, "not-an-ip")
    c = parse_canaries("192.168.1.1:23\n192.168.20.0/30, [2001:db8::5]:445, junk")
    assert [(str(n), p) for n, p in c] == [("192.168.1.1/32", 23), ("192.168.20.0/30", None), ("2001:db8::5/128", 445)]


def test_feed_parsers():
    assert parse_feed("urlhaus", "# c\n127.0.0.1\tbad.example\n127.0.0.1\tEvil.Example.\n") == \
        [("domain", "bad.example", "malware download site"), ("domain", "evil.example", "malware download site")]
    tf = ('# header\n"2026-10-01 10:00:00", "1", "c2.example.net", "domain", "botnet_cc", "win.x", "None", "AgentTesla", '
          '"", "100"\n"2026-10-01 10:00:00", "2", "203.0.113.66:443", "ip:port", "botnet_cc", "win.y", "None", "Cobalt Strike"\n')
    assert parse_feed("threatfox", tf) == [("domain", "c2.example.net", "AgentTesla / botnet cc"),
                                           ("ip", "203.0.113.66", "Cobalt Strike / botnet cc")]
    assert parse_feed("feodo", "# x\n198.51.100.7\n") == [("ip", "198.51.100.7", "botnet command & control server")]
    assert parse_feed("sslbl_ja3", "# ja3_md5,Firstseen,Lastseen,Listingreason\n"
                                   "e7d705a3286e19ea42f587b344ee6865,2019-01-01,2026-01-01,Tofsee\n")[0] == \
        ("ja3", "e7d705a3286e19ea42f587b344ee6865", "Tofsee")
    # abuse.ch API answers (the old download URLs answer 401 now)
    uh = ('{"query_status": "ok", "urls": [{"url": "http://Bad.Example./x.exe", "host": "Bad.Example.", "threat": "malware_download"},'
          ' {"url": "http://198.51.100.9/a", "host": "198.51.100.9", "threat": "malware_download"}]}')
    assert parse_feed("urlhaus", uh) == [("domain", "bad.example", "malware download site (malware download)"),
                                         ("ip", "198.51.100.9", "malware download site (malware download)")]
    tfa = ('{"query_status": "ok", "data": [{"ioc": "c2.example.net", "ioc_type": "domain", "threat_type": "botnet_cc", '
           '"malware_printable": "AgentTesla"}, {"ioc": "203.0.113.66:443", "ioc_type": "ip:port", "threat_type": "botnet_cc", '
           '"malware_printable": "Cobalt Strike"}, {"ioc": "abc", "ioc_type": "md5_hash", "threat_type": "payload"}]}')
    assert parse_feed("threatfox", tfa) == [("domain", "c2.example.net", "AgentTesla / botnet cc"),
                                            ("ip", "203.0.113.66", "Cobalt Strike / botnet cc")]
    assert parse_feed("threatfox", '{"query_status": "no_results"}') == []
    # a malware URL on a shared site (GitHub release, Steam profile dead drop) does not make the whole site malicious;
    # low-confidence ThreatFox IOCs are skipped
    shared = ('{"query_status": "ok", "data": ['
              '{"ioc": "https://github.com/x/y/releases/download/1/a.exe", "ioc_type": "url", "malware_printable": "Lumma"},'
              '{"ioc": "https://steamcommunity.com/profiles/7656", "ioc_type": "url", "malware_printable": "Vidar"},'
              '{"ioc": "https://raw.githubusercontent.com/x/y/main/p.ps1", "ioc_type": "url"},'
              '{"ioc": "steamcommunity.com", "ioc_type": "domain"},'
              '{"ioc": "maybe.example", "ioc_type": "domain", "confidence_level": 25},'
              '{"ioc": "evil.github.io", "ioc_type": "domain", "confidence_level": "75"}]}')
    assert parse_feed("threatfox", shared) == [("domain", "evil.github.io", None)]
    assert parse_feed("urlhaus", '{"query_status": "ok", "urls": [{"host": "cdn.discordapp.com"}, {"host": "bad.example"}]}') \
        == [("domain", "bad.example", "malware download site")]
    with pytest.raises(RuntimeError, match="Auth-Key"):
        parse_feed("urlhaus", '{"query_status": "unknown_auth_key"}')
    exits = parse_feed("tor_exit", '{"relays": [{"n": "x", "a": ["192.0.2.11"]}]}')  # Onionoo, flag=Exit
    assert exits == [("ip", "192.0.2.11", "Tor exit node")]
    tor = parse_feed("tor_relay", '{"relays": [{"n": "x", "a": ["192.0.2.9", "[2001:db8::9]"]}]}')
    assert {v for _, v, _ in tor} == {"192.0.2.9", "2001:db8::9"}


def test_exposure_diff():
    fwd = describe_rule({"uuid": "1", "interface": "wan", "protocol": "TCP", "destination_port": "443",
                         "target": "192.168.1.10", "local-port": "443", "description": "web"})
    rule = describe_rule({"action": "pass", "interface": "wan", "source_net": "any", "destination_net": "192.168.1.20",
                          "destination_port": "22"})
    assert "⇒ 192.168.1.10:443" in fwd and opens_inbound(fwd) and opens_inbound(rule)
    assert not opens_inbound(describe_rule({"action": "block", "interface": "lan"}))
    added, changed, removed = exposure_changes({"a": "x", "b": "y"}, {"a": "x2", "c": "z"})
    assert (added, removed) == (["z"], ["y"]) and changed == ["x  →  x2"]


def test_dns_redirects():
    rdr = {"interface": "lan", "protocol": "TCP/UDP", "destination_net": "!lan", "destination_port": "53",
           "target": "127.0.0.1", "local-port": "53", "description": "force DNS"}
    assert len(dns_redirects([rdr])) == 1 and "force DNS" in dns_redirects([rdr])[0]
    assert dns_redirects([{**rdr, "target": "lanip"}, {**rdr, "destination_port": "domain", "target": "192.168.1.1"},
                          {**rdr, "destination_port": "1-1024"}]).__len__() == 3
    assert dns_redirects([{**rdr, "enabled": "0"}, {**rdr, "disabled": "1"}, {**rdr, "nordr": "1"},
                          {**rdr, "destination_port": "443"}, {**rdr, "target": "9.9.9.9"}]) == []
    assert dns_redirects(None) == []


def test_nat_redirects_any_port():
    # OPNsense shows well-known ports by name; the target is an interface address ("VLAN_IoT address")
    iot = {"interface": "VLAN_IoT", "protocol": "TCP/UDP", "destination_net": "!RFC1918_Networks", "target": "vlan_iotip"}
    got = nat_redirects([{**iot, "destination_port": "domain", "local-port": "domain"},
                         {**iot, "destination_port": "ntp", "local-port": "ntp"},
                         {**iot, "destination_port": "8000:8100"},
                         {**iot, "destination_port": "MyAlias"},             # alias: ports unknown
                         {**iot, "destination_port": "123", "target": "162.159.200.1"}])  # to the internet
    assert [(lo, hi) for lo, hi, _ in got] == [(53, 53), (123, 123), (8000, 8100)]


# ------------------------------------------------------------------- DB ---
async def reset(pool):
    await pool.execute("TRUNCATE events, alerts, devices, device_profile, device_hourly, hourly_stats, intel_indicators, "
                       "seen_domains, risk_scores, alert_filters")
    await pool.execute("DELETE FROM kv WHERE key LIKE 'wm:%' OR key LIKE 'beh:%' OR key LIKE 'feedback:%' OR key LIKE 'intel:%' "
                       "OR key LIKE 'nod:%'")
    from lookingglass import alert_filters
    alert_filters.invalidate()


async def rules(pool, rule):
    return [dict(r) for r in await pool.fetch("SELECT title, severity, host(src_ip) ip, data, description FROM alerts "
                                               "WHERE rule = $1 ORDER BY id", rule)]


def run(coro_fn):
    async def main():
        await db.connect(DSN)
        try:
            await reset(db.pool())
            await coro_fn(db.pool())
            await reset(db.pool())
        finally:
            await db.close()
    asyncio.run(main())


@needs_db
def test_new_behavior_respects_learning_peers_and_predictability():
    async def body(pool):
        old = NOW - timedelta(days=10)
        cams = {"aa:00:00:00:00:01": "192.168.30.11", "aa:00:00:00:00:02": "192.168.30.12", "aa:00:00:00:00:03": "192.168.30.13"}
        for mac, ip in cams.items():
            await pool.execute("INSERT INTO devices (mac, ip, vendor, hostname) VALUES ($1, $2::inet, 'Reolink', $3)", mac, ip,
                               f"cam{ip[-1]}")
            await pool.execute("INSERT INTO device_profile (key, kind, value, first_seen, last_seen, hits) VALUES "
                               "($1, 'country', 'NL', $2, $2, 50), ($1, 'port', 'tcp/443', $2, $2, 50)", mac, old)
        # the other two cameras also use the US: normal for this vendor; nobody uses RU or SSH
        for mac in list(cams)[1:]:
            await pool.execute("INSERT INTO device_profile (key, kind, value, first_seen, last_seen, hits) VALUES "
                               "($1, 'country', 'US', $2, $2, 5)", mac, old)
        evs = [event(NOW - timedelta(minutes=1), "firewall", severity=6, action="pass", src_ip="192.168.30.11",
                     dst_ip="198.51.100.1", dst_port=443, proto="tcp", dst_country="US"),
               event(NOW - timedelta(minutes=1), "firewall", severity=6, action="pass", src_ip="192.168.30.11",
                     dst_ip="203.0.113.1", dst_port=22, proto="tcp", dst_country="RU")]
        await db.copy_events(evs)
        await db.kv_set("wm:profile", 0)
        await Behavior(Settings(), DetectionEngine(Settings()).internal).update_profiles()
        alerts = await rules(pool, "new_behavior")
        titles = " | ".join(a["title"] for a in alerts)
        assert "first time for this device: country RU" in titles and "US" not in titles          # the US is normal for Reolink cameras
        assert "first time for this device: port / protocol tcp/22" in titles
        port = next(a for a in alerts if "tcp/22" in a["title"])
        assert port["severity"] == "high"  # low + no peer does it + SSH
        assert "cam1 (192.168.30.11)" in port["title"]
        # another kind of device on the network does it too (a phone and a PC both fetching mail over IMAPS): stays low
        await pool.execute("INSERT INTO devices (mac, ip, vendor) VALUES ('cc:00:00:00:00:01', '192.168.30.60', 'Dell')")
        await pool.execute("INSERT INTO device_profile (key, kind, value, first_seen, last_seen, hits) VALUES "
                           "('cc:00:00:00:00:01', 'port', 'tcp/993', $1, $1, 5)", old)
        await db.copy_events([event(NOW, "firewall", severity=6, action="pass", src_ip="192.168.30.12", dst_ip="198.51.100.9",
                                    dst_port=993, proto="tcp", dst_country="NL")])
        await Behavior(Settings(), DetectionEngine(Settings()).internal).update_profiles()
        imap = next(a for a in await rules(pool, "new_behavior") if "tcp/993" in a["title"])
        assert imap["severity"] == "low" and "other devices on the network do" in imap["description"]
        # a device that is still learning: nothing
        await pool.execute("INSERT INTO devices (mac, ip, vendor) VALUES ('bb:00:00:00:00:01', '192.168.30.50', 'X')")
        await pool.execute("INSERT INTO device_profile (key, kind, value, first_seen) VALUES ('bb:00:00:00:00:01', 'country', 'NL', now())")
        await db.copy_events([event(NOW, "firewall", severity=6, action="pass", src_ip="192.168.30.50", dst_ip="203.0.113.2",
                                    dst_port=443, proto="tcp", dst_country="CN")])
        before = len(await rules(pool, "new_behavior"))
        await Behavior(Settings(), DetectionEngine(Settings()).internal).update_profiles()
        assert len(await rules(pool, "new_behavior")) == before
        # excluded devices are never analysed
        await db.copy_events([event(NOW, "firewall", severity=6, action="pass", src_ip="192.168.30.12", dst_ip="203.0.113.3",
                                    dst_port=3389, proto="tcp", dst_country="KP")])
        s = Settings(behavior_exclude="aa:00:00:00:00:02")
        await Behavior(s, DetectionEngine(s).internal).update_profiles()
        assert not [a for a in await rules(pool, "new_behavior") if "KP" in a["title"] or "3389" in a["title"]]
    run(body)


@needs_db
def test_new_behavior_per_device_settings():
    """A device's own "new ..." switches, quiet period and predictable limit win over the global settings."""
    async def body(pool):
        old = NOW - timedelta(days=10)
        devs = {"aa:00:00:00:00:01": ("192.168.30.11", '{"new_country": false}'),        # country alerts off
                "aa:00:00:00:00:02": ("192.168.30.12", '{"min_days": 30}'),              # still in its quiet period
                "aa:00:00:00:00:03": ("192.168.30.13", '{}'),                            # global settings
                "aa:00:00:00:00:04": ("192.168.30.14", '{"new_port": true}'),            # on although globally off
                "aa:00:00:00:00:05": ("192.168.30.15", '{"new_country": "silent"}'),     # stored muted
                "aa:00:00:00:00:06": ("10.8.0.2", '{}'),                                 # phone: silent by type
                "aa:00:00:00:00:07": ("10.8.0.3", '{"new_country": "alert"}')}           # own setting beats its type
        types = {"aa:00:00:00:00:06": "phone", "aa:00:00:00:00:07": "phone"}
        for i, (mac, (ip, lim)) in enumerate(devs.items()):
            await pool.execute("INSERT INTO devices (mac, ip, vendor, limits, device_type) "
                               "VALUES ($1, $2::inet, $3, $4::text::jsonb, $5)", mac, ip, f"V{i}", lim, types.get(mac))
            await pool.execute("INSERT INTO device_profile (key, kind, value, first_seen, last_seen, hits) VALUES "
                               "($1, 'country', 'NL', $2, $2, 50), ($1, 'port', 'tcp/443', $2, $2, 50)", mac, old)
        await db.copy_events([event(NOW - timedelta(minutes=1), "firewall", severity=6, action="pass", src_ip=ip,
                                    dst_ip="203.0.113.1", dst_port=8443, proto="tcp", dst_country="RU")
                              for ip, _ in devs.values()])
        await db.kv_set("wm:profile", 0)
        s = Settings(behavior_new_port=False, internal_networks="10.8.0.0/24")  # countries on, ports off; quiet 5 days
        await Behavior(s, DetectionEngine(s).internal).update_profiles()
        rows = await pool.fetch("SELECT host(src_ip) ip, title, status, close_reason FROM alerts WHERE rule = 'new_behavior'")
        shown = {(r["ip"], "country" if "country" in r["title"] else "port") for r in rows if r["status"] == "open"}
        assert shown == {("192.168.30.13", "country"), ("192.168.30.14", "country"), ("192.168.30.14", "port"),
                         ("10.8.0.3", "country")}
        # the phone type: countries and ports silent (ports even though globally off)
        muted = sorted((r["ip"], "country" if "country" in r["title"] else "port", r["status"], r["close_reason"])
                       for r in rows if r["status"] != "open")
        assert muted == [("10.8.0.2", "country", "closed", "muted"), ("10.8.0.2", "port", "closed", "muted"),
                         ("10.8.0.3", "port", "closed", "muted"), ("192.168.30.15", "country", "closed", "muted")]
        # muted alerts still count for combinations: the risk score and corroboration see it, the alert list does not
        assert "new_behavior" in (await evidence("192.168.30.15", "beaconing"))["other_alerts"]
        await Behavior(s, DetectionEngine(s).internal).risk()
        assert await pool.fetchval("SELECT score FROM risk_scores WHERE entity = '192.168.30.15'") > 0
        # it happens again: still muted, sightings collected
        await raise_alert("new_behavior", "low", "again", next(r for r in await pool.fetch(
            "SELECT fingerprint FROM alerts WHERE close_reason = 'muted'"))["fingerprint"], src_ip="192.168.30.15", silent=True)
        assert await pool.fetchval("SELECT count(*) FROM alerts WHERE status = 'open' AND host(src_ip) = '192.168.30.15'") == 0
    run(body)


@needs_db
def test_volume_ml_and_hour_of_week():
    async def body(pool):
        hour = NOW.replace(minute=0, second=0, microsecond=0) - timedelta(hours=1)
        r = random.Random(5)
        rows = []
        for i in range(1, 7 * 24):
            for d in range(4):
                f = {"connections": 100 + r.randint(-20, 20), "destinations": 20 + r.randint(-3, 3), "ports": 3,
                     "countries": 2, "dns": 200 + r.randint(-30, 30), "failed_lookups": r.randint(0, 2), "blocked": r.randint(0, 3)}
                rows.append((f"dev{d}", hour - timedelta(hours=i), f"192.168.1.{20 + d}", f))
        rows.append(("dev0", hour, "192.168.1.20", {"connections": 9000, "destinations": 900, "ports": 40, "countries": 25,
                                                   "dns": 210, "failed_lookups": 1, "blocked": 2}))
        rows.append(("dev1", hour, "192.168.1.21", {"connections": 105, "destinations": 21, "ports": 3, "countries": 2,
                                                   "dns": 190, "failed_lookups": 1, "blocked": 1}))
        await pool.executemany("INSERT INTO device_hourly (key, hour, ip, features) VALUES ($1, $2, $3::inet, $4)", rows)
        b = Behavior(Settings(), DetectionEngine(Settings()).internal)
        await b.volume(hour)
        vol = await rules(pool, "volume_spike")
        assert [a["ip"] for a in vol] == ["192.168.1.20"] and "connections 9,000" in vol[0]["title"]
        await b.ml(hour)
        ml = await rules(pool, "ml_anomaly")
        assert [a["ip"] for a in ml] == ["192.168.1.20"] and "normally ~" in ml[0]["description"]
        # hour of the week: 3 earlier weeks with ~50 blocks, now 900
        await pool.executemany("INSERT INTO hourly_stats (metric, hour, value) VALUES ($1, $2, $3)",
                               [("blocks", hour - timedelta(days=7 * w), 50 + w) for w in (1, 2, 3)]
                               + [("blocks", hour, 900), ("dns", hour, 40)]
                               + [("dns", hour - timedelta(days=7 * w), 41) for w in (1, 2, 3)])
        await b.seasonal(hour)
        season = await rules(pool, "unusual_volume")
        assert len(season) == 1 and "firewall blocks: 900" in season[0]["title"] and season[0]["severity"] == "medium"
        s2 = Settings(seasonal_ignore="blocks")
        await pool.execute("DELETE FROM alerts")
        await Behavior(s2, DetectionEngine(s2).internal).seasonal(hour)
        assert not await rules(pool, "unusual_volume")
        # only at this hour of the week (local time): ignored now, the same alert at another hour still comes
        from zoneinfo import ZoneInfo
        from lookingglass.behavior import DAYS
        loc = hour.astimezone(ZoneInfo(Settings().timezone or "UTC"))
        here = f"blocks {DAYS[loc.weekday()]} {loc.hour:02d}-{loc.hour + 1:02d}"
        s3 = Settings(seasonal_ignore=here)
        await Behavior(s3, DetectionEngine(s3).internal).seasonal(hour)
        assert not await rules(pool, "unusual_volume")
        s4 = Settings(seasonal_ignore=f"blocks {DAYS[(loc.weekday() + 1) % 7]} {loc.hour:02d}-{loc.hour + 1:02d}")
        await Behavior(s4, DetectionEngine(s4).internal).seasonal(hour)
        season = await rules(pool, "unusual_volume")
        assert len(season) == 1 and f"'{here}'" in season[0]["description"]
    run(body)


@needs_db
def test_risk_score_and_feedback():
    async def body(pool):
        await pool.execute(
            "INSERT INTO alerts (rule, severity, title, fingerprint, src_ip, last_seen) VALUES "
            "('beaconing', 'medium', 'b', 'r1', '192.168.1.50', now()), ('lateral_movement', 'high', 'l', 'r2', '192.168.1.50', now()), "
            "('dns_bypass', 'high', 'd', 'r3', '192.168.1.50', now()), ('port_scan', 'high', 'p', 'r4', '192.168.1.50', now()), "
            "('port_scan', 'low', 'p', 'r5', '192.168.1.51', now() - interval '3 days')")
        b = Behavior(Settings(), DetectionEngine(Settings()).internal)
        await b.risk()
        score = await pool.fetchval("SELECT score FROM risk_scores WHERE entity = '192.168.1.50'")
        assert 60 <= score <= 69  # 8 + 20 + 20 + 20 (port_scan counted once, highest)
        assert await pool.fetchval("SELECT score FROM risk_scores WHERE entity = '192.168.1.51'") < 0.5  # 3 pts, 3 half-lives
        assert [a["ip"] for a in await rules(pool, "risk_score")] == ["192.168.1.50"]
        s = Settings(risk_exclude="192.168.1.50")
        await pool.execute("DELETE FROM alerts WHERE rule = 'risk_score'")
        await Behavior(s, DetectionEngine(s).internal).risk()
        assert not await rules(pool, "risk_score")
        # three false positives for the same rule + address -> suggestion; auto mode -> severity rule
        await pool.execute("INSERT INTO alerts (rule, severity, title, fingerprint, src_ip, status, close_reason) "
                           "SELECT 'beaconing', 'low', 'b' || i, 'fp' || i, '192.168.1.60', 'closed', 'false_positive' "
                           "FROM generate_series(1, 3) i")
        sug = await b.feedback()
        assert [(x["rule"], x["ip"], x["count"]) for x in sug] == [("beaconing", "192.168.1.60", 3)]
        await db.kv_set("feedback:dismissed", [sug[0]["id"]])
        assert await b.feedback() == []
        await db.kv_set("feedback:dismissed", [])
        auto = Settings(feedback_mode="auto")
        await Behavior(auto, DetectionEngine(auto).internal).feedback()
        f = await pool.fetchrow("SELECT name, action, set_severity, networks FROM alert_filters")
        assert f["action"] == "severity" and f["set_severity"] == "info" and "192.168.1.60" in f["networks"]
        assert f["name"].startswith("Learned:")
        assert await b.feedback() == []  # covered by the rule now
    run(body)


def test_clean_limits():
    assert clean_limits({"volume_factor": "25", "ml_sensitivity": "low", "risk_threshold": ""}) == \
        {"volume_factor": 25, "ml_sensitivity": "low"}
    assert clean_limits({"volume_factor": 0, "risk_threshold": 0}) == {"volume_factor": 0, "risk_threshold": 0}
    assert clean_limits(None) == {} and clean_limits({}) == {}
    assert clean_limits({"new_country": "off", "new_port": True, "odd_hours": "silent", "new_tls": "", "stable_max": "0",
                         "min_days": 2, "ml_sensitivity": "default", "ml_alerts": "silent", "new_domain": "alert"}) == \
        {"new_country": "off", "new_port": "alert", "odd_hours": "silent", "stable_max": 0, "min_days": 2,
         "ml_alerts": "silent", "new_domain": "alert"}
    for bad in ({"volume_factor": "x"}, {"volume_factor": 5000}, {"ml_sensitivity": "extreme"}, {"nope": 1}, [1],
                {"new_domain": "maybe"}, {"min_days": 0}, {"stable_max": True}, {"volume_alerts": "off"}):
        with pytest.raises(ValueError):
            clean_limits(bad)


@needs_db
def test_per_device_limits():
    async def body(pool):
        hour = NOW.replace(minute=0, second=0, microsecond=0) - timedelta(hours=1)
        r = random.Random(5)
        rows = []
        for i in range(1, 7 * 24):
            for d in range(4):
                f = {"connections": 100 + r.randint(-20, 20), "destinations": 20 + r.randint(-3, 3), "ports": 3,
                     "countries": 2, "dns": 200 + r.randint(-30, 30), "failed_lookups": r.randint(0, 2), "blocked": r.randint(0, 3)}
                rows.append((f"aa:00:00:00:00:0{d}", hour - timedelta(hours=i), f"192.168.1.{20 + d}", f))
        spike = {"connections": 9000, "destinations": 900, "ports": 40, "countries": 25, "dns": 210, "failed_lookups": 1,
                 "blocked": 2}
        rows.append(("aa:00:00:00:00:00", hour, "192.168.1.20", spike))                     # 90x: busy-at-random device
        rows.append(("aa:00:00:00:00:01", hour, "192.168.1.21", {**spike, "connections": 600}))  # 6x: steady device
        await pool.executemany("INSERT INTO device_hourly (key, hour, ip, features) VALUES ($1, $2, $3::inet, $4)", rows)
        await pool.execute(
            "INSERT INTO devices (mac, ip, limits) VALUES ('aa:00:00:00:00:00', '192.168.1.20', "
            "'{\"volume_factor\": 100, \"ml_sensitivity\": \"off\", \"risk_threshold\": 0}'), "
            "('aa:00:00:00:00:01', '192.168.1.21', '{\"volume_factor\": 5, \"risk_threshold\": 20}')")
        b = Behavior(Settings(), DetectionEngine(Settings()).internal)
        await b.volume(hour)
        vol = await rules(pool, "volume_spike")
        # the global factor (10) would alert on .20 and not on .21; the device limits turn that around
        assert [a["ip"] for a in vol] == ["192.168.1.21"] and "set for this device" in vol[0]["description"]
        await b.ml(hour)
        assert "192.168.1.20" not in [a["ip"] for a in await rules(pool, "ml_anomaly")]
        # a device limit works even when the global setting is off
        await pool.execute("DELETE FROM alerts")
        off = Settings(behavior_volume_factor=0)
        await Behavior(off, DetectionEngine(off).internal).volume(hour)
        assert [a["ip"] for a in await rules(pool, "volume_spike")] == ["192.168.1.21"]
        # risk: 48 points; the global threshold is 60, .21 alerts from 20, .20 never
        await pool.execute("DELETE FROM alerts")
        await pool.execute(
            "INSERT INTO alerts (rule, severity, title, fingerprint, src_ip, last_seen) VALUES "
            "('beaconing', 'medium', 'b', 'r1', '192.168.1.20', now()), ('lateral_movement', 'high', 'l', 'r2', '192.168.1.20', now()), "
            "('dns_bypass', 'high', 'd', 'r3', '192.168.1.20', now()), ('beaconing', 'medium', 'b', 'r4', '192.168.1.21', now()), "
            "('lateral_movement', 'high', 'l', 'r5', '192.168.1.21', now()), ('dns_bypass', 'high', 'd', 'r6', '192.168.1.21', now()), "
            "('beaconing', 'medium', 'b', 'r7', '192.168.1.22', now()), ('lateral_movement', 'high', 'l', 'r8', '192.168.1.22', now()), "
            "('dns_bypass', 'high', 'd', 'r9', '192.168.1.22', now())")
        await b.risk()
        risk = await rules(pool, "risk_score")
        assert [(a["ip"], a["severity"]) for a in risk] == [("192.168.1.21", "critical")]
        assert "set for this device" in risk[0]["description"]
    run(body)


def test_clean_limits_baseline():
    # a device's own normal hour: numbers per category, empty = learned; nothing set = no key at all
    assert clean_limits({"baseline": {"connections": "2000", "dns": "", "blocked": 0, "ports": "2,5"}}) == \
        {"baseline": {"connections": 2000, "blocked": 0, "ports": 2.5}}
    assert clean_limits({"baseline": {"connections": ""}}) == {} and clean_limits({"baseline": None}) == {}
    for bad in ({"baseline": {"bytes": 1}}, {"baseline": {"dns": "x"}}, {"baseline": {"dns": -1}},
                {"baseline": {"dns": "inf"}}, {"baseline": {"dns": 10 ** 9}}, {"baseline": [1]}):
        with pytest.raises(ValueError):
            clean_limits(bad)


def test_ml_sensitivity_levels():
    from lookingglass.app_config import BY_KEY
    from lookingglass.behavior import ML_LEVELS
    order = list(ML_LEVELS)
    assert order == ["very_low", "low", "medium_low", "medium", "medium_high", "high", "very_high"]
    assert BY_KEY["anomaly_ml_sensitivity"].choices == tuple(order)
    # each step alerts more: a lower score percentile and fewer deviations
    for a, b in zip(order, order[1:]):
        assert ML_LEVELS[a][0] > ML_LEVELS[b][0] and ML_LEVELS[a][1] > ML_LEVELS[b][1]
    assert clean_limits({"ml_sensitivity": "very_high"}) == {"ml_sensitivity": "very_high"}
    with pytest.raises(ValueError):
        clean_limits({"ml_sensitivity": "extreme"})


def test_clean_limits_ml_modes():
    assert clean_limits({"ml_modes": {"connections": "silent", "dns": "", "blocked": "default", "ports": "ALERT"}}) == \
        {"ml_modes": {"connections": "silent", "ports": "alert"}}
    assert clean_limits({"ml_modes": {"dns": ""}}) == {}
    for bad in ({"ml_modes": {"bytes": "silent"}}, {"ml_modes": {"dns": "off"}}, {"ml_modes": ["dns"]}):
        with pytest.raises(ValueError):
            clean_limits(bad)


@needs_db
def test_machine_learning_alert_or_silent_per_category():
    async def body(pool):
        hour = NOW.replace(minute=0, second=0, microsecond=0) - timedelta(hours=1)
        r = random.Random(5)
        rows = []
        for i in range(1, 7 * 24):
            for d in range(4):
                f = {"connections": 100 + r.randint(-20, 20), "destinations": 20 + r.randint(-3, 3), "ports": 3,
                     "countries": 2, "dns": 200 + r.randint(-30, 30), "failed_lookups": r.randint(0, 2), "blocked": r.randint(0, 3)}
                rows.append((f"aa:00:00:00:00:0{d}", hour - timedelta(hours=i), f"192.168.1.{20 + d}", f))
        spike = {"connections": 9000, "destinations": 900, "ports": 40, "countries": 25, "dns": 210, "failed_lookups": 1,
                 "blocked": 2}
        for d in range(4):
            rows.append((f"aa:00:00:00:00:0{d}", hour, f"192.168.1.{20 + d}", spike))
        await pool.executemany("INSERT INTO device_hourly (key, hour, ip, features) VALUES ($1, $2, $3::inet, $4)", rows)
        every = {"connections": "silent", "destinations": "silent", "ports": "silent", "countries": "silent"}
        await pool.execute(
            "INSERT INTO devices (mac, ip, limits) VALUES ('aa:00:00:00:00:00', '192.168.1.20', $1), "
            "('aa:00:00:00:00:01', '192.168.1.21', $2), ('aa:00:00:00:00:02', '192.168.1.22', $3)",
            {"ml_modes": every},                                     # every category it is off in: silent
            {"ml_modes": {"connections": "silent"}},                 # one of them silent, the others alert
            {"ml_alerts": "silent", "ml_modes": {"ports": "alert"}})  # silent in general, but ports alert
        await Behavior(Settings(), DetectionEngine(Settings()).internal).ml(hour)
        got = {r["ip"]: r for r in await pool.fetch(
            "SELECT host(src_ip) ip, close_reason, title, description FROM alerts WHERE rule = 'ml_anomaly'")}
        assert set(got) == {"192.168.1.20", "192.168.1.21", "192.168.1.22", "192.168.1.23"}
        assert got["192.168.1.20"]["close_reason"] == "muted"
        assert "Silent for this device: connections" in got["192.168.1.20"]["description"]
        assert got["192.168.1.21"]["close_reason"] is None and "connections" not in got["192.168.1.21"]["title"]
        assert got["192.168.1.22"]["close_reason"] is None and got["192.168.1.23"]["close_reason"] is None
    run(body)


@needs_db
def test_own_normal_hour_overrides_the_learned_median():
    async def body(pool):
        hour = NOW.replace(minute=0, second=0, microsecond=0) - timedelta(hours=1)
        r = random.Random(5)
        rows = []
        for i in range(1, 7 * 24):
            for d in range(4):
                f = {"connections": 100 + r.randint(-20, 20), "destinations": 20 + r.randint(-3, 3), "ports": 3,
                     "countries": 2, "dns": 200 + r.randint(-30, 30), "failed_lookups": r.randint(0, 2), "blocked": r.randint(0, 3)}
                rows.append((f"aa:00:00:00:00:0{d}", hour - timedelta(hours=i), f"192.168.1.{20 + d}", f))
        spike = {"connections": 9000, "destinations": 900, "ports": 40, "countries": 25, "dns": 210, "failed_lookups": 1,
                 "blocked": 2}
        rows.append(("aa:00:00:00:00:00", hour, "192.168.1.20", {**spike, "connections": 600}))  # 6x the learned median
        rows.append(("aa:00:00:00:00:01", hour, "192.168.1.21", spike))                         # 90x the learned median
        rows.append(("aa:00:00:00:00:02", hour, "192.168.1.22", spike))                         # the same, nothing set
        await pool.executemany("INSERT INTO device_hourly (key, hour, ip, features) VALUES ($1, $2, $3::inet, $4)", rows)
        await pool.execute(
            "INSERT INTO devices (mac, ip, limits) VALUES ('aa:00:00:00:00:00', '192.168.1.20', $1), "
            "('aa:00:00:00:00:01', '192.168.1.21', $2)",
            {"baseline": {"connections": 10}},  # a very quiet device: 600 is a spike now (60x)
            {"baseline": {"connections": 9000, "destinations": 900, "ports": 40, "countries": 25}})  # that IS normal
        b = Behavior(Settings(), DetectionEngine(Settings()).internal)
        await b.volume(hour)
        vol = await rules(pool, "volume_spike")
        assert sorted(a["ip"] for a in vol) == ["192.168.1.20", "192.168.1.22"]
        assert "normally ~10, set by hand" in next(a for a in vol if a["ip"] == "192.168.1.20")["description"]
        await b.ml(hour)
        ml = [a["ip"] for a in await rules(pool, "ml_anomaly")]
        assert "192.168.1.22" in ml and "192.168.1.21" not in ml
        # what the Devices page shows: the learned medians per category and per hour of the day
        base = await learned_baseline(Settings(), ["aa:00:00:00:00:02"])
        feats = {f["key"]: f for f in base["features"]}
        assert base["hours"] == 7 * 24 and 90 <= feats["connections"]["median"] <= 110 and feats["ports"]["median"] == 3
        assert feats["connections"]["p90"] >= feats["connections"]["median"] and feats["dns"]["volume"]
        assert len(base["by_hour"]) == 24 and base["need"] == {"volume": 72, "ml": 48}
        assert (await learned_baseline(Settings(), ["nobody"]))["hours"] == 0
    run(body)


@needs_db
def test_threat_intel_canary_and_arp():
    async def body(pool):
        await pool.executemany("INSERT INTO intel_indicators (kind, value, feed, info) VALUES ($1, $2, $3, $4)", [
            ("domain", "evil.example", "urlhaus", "malware download site"),
            ("domain", "s3-eu-west-1.amazonaws.com", "urlhaus", "malware download site"),
            ("domain", "evil.s3.us-east-2.amazonaws.com", "threatfox", None),
            ("ip", "203.0.113.66", "feodo", "botnet command & control server"),
            ("ip", "198.51.100.9", "tor_relay", "Tor relay"),
            ("ja3", "e7d705a3286e19ea42f587b344ee6865", "sslbl_ja3", "Tofsee")])
        await db.kv_set("intel:version", 1)
        t = NOW - timedelta(minutes=1)
        await db.copy_events([
            event(t, "unbound", severity=6, src_ip="192.168.1.30", domain="cdn.evil.example", action="pass"),
            event(t, "unbound", severity=6, src_ip="192.168.1.31", domain="pool.supportxmr.com", action="pass"),
            event(t, "unbound", severity=6, src_ip="192.168.1.36", domain="polarsteps.s3-eu-west-1.amazonaws.com",
                  action="pass"),
            event(t, "unbound", severity=6, src_ip="192.168.1.37", domain="evil.s3.us-east-2.amazonaws.com", action="pass"),
            event(t, "firewall", severity=6, action="pass", src_ip="192.168.1.32", dst_ip="203.0.113.66", dst_port=443),
            event(t, "firewall", severity=6, action="pass", src_ip="192.168.1.33", dst_ip="198.51.100.9", dst_port=9001),
            event(t, "firewall", severity=6, action="pass", src_ip="192.168.1.34", dst_ip="198.51.100.9", dst_port=9001),
            event(t, "suricata", severity=6, action="tls", src_ip="192.168.1.35", dst_ip="192.0.2.1", domain="x.example",
                  data={"ja3": "e7d705a3286e19ea42f587b344ee6865"}),
            event(t, "firewall", severity=6, action="block", src_ip="192.168.1.40", dst_ip="192.168.1.1", dst_port=23),
            event(t, "firewall", severity=6, action="block", src_ip="192.168.1.41", dst_ip="192.168.1.1", dst_port=443),
            event(t, "firewall", severity=6, action="block", src_ip="192.168.1.42", dst_ip="192.168.1.1", dst_port=23),
            *[event(t, "arp", severity=4, action="arp_move", src_ip="192.168.1.77", data={"to": f"aa:aa:aa:aa:aa:0{i % 2}"})
              for i in range(4)],
            event(t, "arp", severity=2, action="arp_conflict", src_ip="192.168.1.1", data={"mac": "de:ad:be:ef:00:01"}),
        ])
        s = Settings(intel_tor_allow="192.168.1.34", canary_targets="192.168.1.1:23", canary_exclude="192.168.1.42")
        eng = DetectionEngine(s)
        for rule in (eng.threat_intel, eng.canary, eng.arp_spoofing):
            await rule()
        feed = {a["ip"]: a for a in await rules(pool, "threat_feed")}
        assert feed["192.168.1.30"]["severity"] == "high" and "evil.example" in feed["192.168.1.30"]["title"]
        assert feed["192.168.1.32"]["severity"] == "critical"   # allowed connection to a botnet C2
        assert "192.168.1.36" not in feed  # a bucket in front of a listed shared S3 endpoint
        assert "evil.s3.us-east-2.amazonaws.com" in feed["192.168.1.37"]["title"]  # a listed bucket of its own
        assert [a["ip"] for a in await rules(pool, "crypto_mining")] == ["192.168.1.31"]
        assert [a["ip"] for a in await rules(pool, "tor")] == ["192.168.1.33"]  # .34 is allowed to use Tor
        assert "Tofsee" in (await rules(pool, "malicious_tls"))[0]["title"]
        assert [a["ip"] for a in await rules(pool, "canary")] == ["192.168.1.40"]  # .41: other port, .42: excluded
        arp = await rules(pool, "arp_spoofing")
        assert {a["title"].split(" ")[0] for a in arp} == {"Device", "192.168.1.77"}
        # allow-list: no more alerts for evil.example
        await pool.execute("DELETE FROM alerts")
        await pool.execute("DELETE FROM kv WHERE key = 'wm:intel'")
        await db.kv_set("wm:intel", 0)
        allow = Settings(intel_allow="evil.example, evil.s3.us-east-2.amazonaws.com, 203.0.113.66", intel_mining=False,
                         intel_tor="off")
        await DetectionEngine(allow).threat_intel()
        assert not await rules(pool, "threat_feed") and not await rules(pool, "crypto_mining") and not await rules(pool, "tor")
        assert await pool.fetchval("SELECT count(*) FROM seen_domains") >= 2  # newly seen domains are tracked
    run(body)


def test_shared_storage_endpoints_and_sites():
    from lookingglass.intel import SharedHosts, check_shared_entry, shared_host
    # the bare regional S3 endpoint is shared (URLhaus lists path-style URLs on it) - a bucket in front of it is not
    for d in ("s3-eu-west-1.amazonaws.com", "s3.eu-west-1.amazonaws.com", "s3.amazonaws.com",
              "s3.dualstack.us-east-2.amazonaws.com", "storage.googleapis.com", "blob.core.windows.net",
              "ams3.digitaloceanspaces.com", "f003.backblazeb2.com", "raw.githubusercontent.com", "github.com"):
        assert shared_host(d), d
    for d in ("polarsteps.s3-eu-west-1.amazonaws.com", "evil.s3.us-east-2.amazonaws.com", "evil.s3.amazonaws.com",
              "evil.storage.googleapis.com", "evil.blob.core.windows.net", "evil.ams3.digitaloceanspaces.com",
              "amazonaws.com", "ec2-1-2-3-4.compute.amazonaws.com", "evil.github.io", "bad.example"):
        assert not shared_host(d), d
    # a URLhaus URL on the shared endpoint is dropped; a bucket of its own stays
    uh = ('{"query_status": "ok", "urls": [{"host": "s3-eu-west-1.amazonaws.com"}, '
          '{"host": "evil.s3.us-east-2.amazonaws.com"}]}')
    assert parse_feed("urlhaus", uh) == [("domain", "evil.s3.us-east-2.amazonaws.com", "malware download site")]
    # your own lists (Settings): add / remove entries
    mine = SharedHosts("github.com, *.files.example", "objects.*.example.net")
    assert mine("x.files.example") and mine("objects.fra.example.net") and not mine("b.objects.fra.example.net")
    assert not mine("s3-eu-west-1.amazonaws.com") and not mine("cdn.discordapp.com")
    assert parse_feed("urlhaus", uh, mine) == [("domain", "s3-eu-west-1.amazonaws.com", "malware download site"),
                                               ("domain", "evil.s3.us-east-2.amazonaws.com", "malware download site")]
    assert SharedHosts("", "")("github.com") is False
    check_shared_entry("s3.*.amazonaws.com", wildcards=True)
    check_shared_entry("*.files.example", wildcards=False)  # = files.example incl. subdomains
    for bad, wild in (("*.com", True), ("s3.amazonaws.*", True), ("a.*.example", False), ("localhost", False),
                      ("a b.com", False)):
        with pytest.raises(ValueError):
            check_shared_entry(bad, wildcards=wild)


def test_shared_settings_validated_and_restorable():
    from lookingglass import app_config
    from lookingglass.config import SHARED_ENDPOINTS, SHARED_SITES
    s = Settings()
    assert s.intel_shared_sites.split(", ") == list(SHARED_SITES)
    assert s.intel_shared_endpoints.split(", ") == list(SHARED_ENDPOINTS)
    ep = app_config.BY_KEY["intel_shared_endpoints"]
    assert app_config._coerce(ep, "s3-*.amazonaws.com\nobjects.*.example.net") == "s3-*.amazonaws.com, objects.*.example.net"
    with pytest.raises(app_config.SettingsError, match=r"\*\.com"):
        app_config._coerce(ep, "s3-*.amazonaws.com\n*.com")
    with pytest.raises(app_config.SettingsError, match="not a domain"):
        app_config._coerce(app_config.BY_KEY["intel_shared_sites"], "github.com\nfiles.*.example")
    view = {f["key"]: f for f in app_config.public_view(s)["fields"]}
    assert view["intel_shared_sites"]["default"] == ", ".join(SHARED_SITES)
    assert "default" not in view["intel_allow"]  # empty by default: nothing to restore


@needs_db
def test_feed_download_and_rdap(monkeypatch):
    responses = {
        "urlhaus-api.abuse.ch": httpx.Response(200, json={"query_status": "ok", "urls": [{"host": "bad.example"}]}),
        "threatfox-api.abuse.ch": httpx.Response(401, text="unauthorized"),
        "feodotracker.abuse.ch": httpx.Response(200, text="198.51.100.7\n"),
        "sslbl.abuse.ch": httpx.Response(200, text="e7d705a3286e19ea42f587b344ee6865,a,b,Tofsee\n"),
        "onionoo.torproject.org": httpx.Response(200, json={"relays": [{"a": ["192.0.2.9"]}]}),
        "check.torproject.org": httpx.Response(200, text="192.0.2.10\n"),
        "rdap.org": httpx.Response(200, json={"events": [{"eventAction": "registration",
                                                          "eventDate": (NOW - timedelta(days=3)).isoformat()}]}),
    }
    seen = []

    async def fake_get(self, url, **kw):
        seen.append((url, (kw.get("headers") or {}).get("Auth-Key")))
        resp = responses[httpx.URL(url).host]
        resp.request = httpx.Request("GET", url)
        return resp
    monkeypatch.setattr(httpx.AsyncClient, "get", fake_get)

    async def fake_post(self, url, **kw):
        seen.append((url, (kw.get("headers") or {}).get("Auth-Key"), kw.get("json")))
        resp = responses[httpx.URL(url).host]
        resp.request = httpx.Request("POST", url)
        return resp
    monkeypatch.setattr(httpx.AsyncClient, "post", fake_post)

    async def body(pool):
        st = await Intel(Settings(abusech_auth_key="k3y")).update(force=True)
        assert st["urlhaus"]["ok"] and st["urlhaus"]["count"] == 1 and st["tor_relay"]["count"] == 1
        assert st["threatfox"]["ok"] is False and "Auth-Key" in st["threatfox"]["error"]
        assert ("https://urlhaus-api.abuse.ch/v1/urls/recent/limit/1000/", "k3y") in seen  # the API, not the old download
        assert ("https://threatfox-api.abuse.ch/api/v1/", "k3y", {"query": "get_iocs", "days": 7}) in seen
        assert ("https://check.torproject.org/torbulkexitlist", None) in seen  # the key only goes to abuse.ch
        assert await pool.fetchval("SELECT count(*) FROM intel_indicators") == 5
        # RDAP: a 3-day-old domain looked up after the 2-day warm-up
        await pool.execute("INSERT INTO seen_domains (domain, first_client) VALUES ('fresh.example', '192.168.1.5')")
        await db.kv_set("nod:since", NOW.timestamp() - 5 * 86400)
        s = Settings(nod_rdap=True)
        await Intel(s).rdap(DetectionEngine(s).internal)
        young = await rules(pool, "young_domain")
        assert young and "3-day-old domain: fresh.example" in young[0]["title"]
        # per device (Devices › settings): off by default for computers and phones, silent / alert on request
        await pool.execute("INSERT INTO devices (mac, ip, device_type, limits) VALUES "
                           "('aa:bb:cc:00:00:06', '192.168.1.6', 'phone', '{}'), "
                           "('aa:bb:cc:00:00:07', '192.168.1.7', 'computer', '{\"young_domain\": \"alert\"}'), "
                           "('aa:bb:cc:00:00:08', '192.168.1.8', 'server', '{\"young_domain\": \"silent\"}')")
        await pool.execute("INSERT INTO seen_domains (domain, first_client) VALUES ('phone.example', '192.168.1.6'), "
                           "('pc.example', '192.168.1.7'), ('nas.example', '192.168.1.8')")
        await Intel(s).rdap(DetectionEngine(s).internal)
        got = {r["domain"]: r for r in await pool.fetch(
            "SELECT split_part(title, ': ', 2) domain, status, close_reason FROM alerts WHERE rule = 'young_domain'")}
        assert "phone.example" not in got
        assert got["pc.example"]["status"] == "open"
        assert got["nas.example"]["status"] == "closed" and got["nas.example"]["close_reason"] == "muted"
    run(body)


@needs_db
def test_ml_ignores_small_absolute_changes():
    async def body(pool):
        hour = NOW.replace(minute=0, second=0, microsecond=0) - timedelta(hours=1)
        base = {"connections": 100, "destinations": 20, "ports": 3, "countries": 2, "dns": 200, "failed_lookups": 0,
                "blocked": 0}
        rows = [(f"dev{d}", hour - timedelta(hours=i), f"192.168.1.{20 + d}", base) for i in range(1, 150) for d in range(4)]
        rows.append(("dev0", hour, "192.168.1.20", {**base, "failed_lookups": 12, "blocked": 9}))  # tiny, but "infinitely" more
        await pool.executemany("INSERT INTO device_hourly (key, hour, ip, features) VALUES ($1, $2, $3::inet, $4)", rows)
        await Behavior(Settings(), DetectionEngine(Settings()).internal).ml(hour)
        assert not await rules(pool, "ml_anomaly")
    run(body)


@needs_db
def test_exposure_watch_alerts_on_new_port_forward():
    from lookingglass.opnsense import ApiError, Poller

    class FakeApi:
        def __init__(self):
            self.nat = [{"uuid": "n1", "enabled": "1", "interface": "wan", "protocol": "TCP", "destination_port": "443",
                         "target": "192.168.1.10", "local-port": "443", "description": "web"}]

        async def search(self, path, rows=500):
            if path == "firewall/d_nat/search_rule":
                return self.nat
            raise ApiError(404, "not found")

    async def body(pool):
        await pool.execute("DELETE FROM kv WHERE key LIKE 'exposure:%'")
        p = object.__new__(Poller)
        p.settings, p.api = Settings(), FakeApi()
        await p.poll_exposure()                       # baseline: no alert
        assert not await rules(pool, "exposure_change")
        p.api.nat.append({"uuid": "n2", "enabled": "1", "interface": "wan", "protocol": "TCP", "destination_port": "3389",
                          "target": "192.168.1.33", "local-port": "3389", "description": "rdp"})
        await p.poll_exposure()
        a = await rules(pool, "exposure_change")
        assert len(a) == 1 and a[0]["severity"] == "medium" and "3389" in a[0]["title"] and "+ " in a[0]["description"]
        await p.poll_exposure()                       # nothing changed since: no new alert
        assert len(await rules(pool, "exposure_change")) == 1
        await pool.execute("DELETE FROM kv WHERE key LIKE 'exposure:%'")
    run(body)


@needs_db
def test_firewall_verdict_in_tor_and_port_alerts():
    """Blocked by OPNsense = not allowed; the alert names the blocking rule."""
    async def body(pool):
        await pool.executemany("INSERT INTO intel_indicators (kind, value, feed, info) VALUES ($1, $2, $3, $4)", [
            ("ip", "37.48.81.43", "tor_relay", "Tor relay"), ("ip", "198.51.100.77", "tor_relay", "Tor relay")])
        await db.kv_set("intel:version", 2)
        t = NOW - timedelta(minutes=1)
        await db.copy_events([
            # PBCam: the firewall's LAN -> WAN rule blocked it
            event(t, "firewall", severity=6, action="block", src_ip="192.168.2.7", dst_ip="37.48.81.43", dst_port=9001,
                  data={"label": "Block LAN to WAN"}),
            # another device: the firewall let it through
            event(t, "firewall", severity=6, action="pass", src_ip="192.168.2.8", dst_ip="198.51.100.77", dst_port=9001),
            # suspicious port, blocked by the firewall
            event(t, "firewall", severity=6, action="block", src_ip="192.168.2.9", dst_ip="203.0.113.70", dst_port=3389,
                  data={"label": "Block LAN to WAN"})])
        eng = DetectionEngine(Settings())
        await eng.threat_intel()
        await eng.suspicious_outbound_ports()
        tor = {a["ip"]: a for a in await rules(pool, "tor")}
        cam = tor["192.168.2.7"]
        assert cam["severity"] == "low" and "tries to connect" in cam["title"] and cam["title"].endswith("- blocked")
        assert "blocked by the OPNsense firewall (rule “Block LAN to WAN”, 1×)" in cam["description"]
        assert tor["192.168.2.8"]["severity"] == "medium" and "ALLOWED" in tor["192.168.2.8"]["description"]
        ports = {a["ip"]: a for a in await rules(pool, "suspicious_outbound_port")}
        # the blocked Tor attempt still counts in combination: its port alert is raised by the Tor alert (corroboration)
        assert "blocked by the OPNsense firewall" in ports["192.168.2.7"]["description"]
        assert "also seen by other sources" in ports["192.168.2.7"]["description"]
        rdp = ports["192.168.2.9"]
        assert rdp["severity"] == "low" and rdp["title"].endswith("blocked") and "Block LAN to WAN" in rdp["description"]
    run(body)


@needs_db
def test_blocked_beaconing_still_counts():
    async def body(pool):
        await db.copy_events([event(NOW - timedelta(minutes=5 * i), "firewall", severity=6, action="block",
                                    src_ip="192.168.2.7", dst_ip="203.0.113.99", dst_port=443, data={"label": "Block LAN to WAN"})
                              for i in range(36)])
        await DetectionEngine(Settings()).beaconing()
        b = await rules(pool, "beaconing")
        assert b and "every 5 min" in b[0]["title"]
        assert "blocked by the OPNsense firewall (rule “Block LAN to WAN”" in b[0]["description"]
        assert "keeps trying" in b[0]["description"]
    run(body)


@needs_db
def test_address_beaconing_ports_are_those_of_the_flow():
    """A Discord voice call: one long UDP flow logged every ~60 s. The alert's ports are those of that flow only (not the
    device's other traffic), so a filter "Beaconing + this device + ports 19294–19344" mutes it."""
    from lookingglass import alert_filters as af

    async def body(pool):
        evs = [event(NOW - timedelta(seconds=61 * i), "firewall", severity=6, action="pass", src_ip="192.168.3.3",
                     dst_ip="104.29.155.171", src_port=50000, dst_port=19341, proto="udp") for i in range(40)]
        evs += [event(NOW - timedelta(seconds=37 * i + 5), "firewall", severity=6, action="pass", src_ip="192.168.3.3",
                      dst_ip=f"151.101.{i}.1", src_port=40000 + i, dst_port=443, proto="tcp") for i in range(30)]
        await db.copy_events(evs)
        await DetectionEngine(Settings()).beaconing()
        b = await rules(pool, "beaconing")
        assert len(b) == 1 and "104.29.155.171" in b[0]["title"]
        assert b[0]["data"]["events"] == {"src": "192.168.3.3", "dst": "104.29.155.171"}
        assert b[0]["data"]["ports"]["dst"] == [19341] and "Alert filters" in b[0]["description"]
        await pool.execute("TRUNCATE alerts")
        await pool.execute("INSERT INTO alert_filters (name, rules, networks, dst_ports, action) "
                           "VALUES ('Discord voice', '{beaconing}', '192.168.3.3/32', '19294-19344', 'suppress')")
        af.invalidate()
        try:
            await DetectionEngine(Settings()).beaconing()
            assert await rules(pool, "beaconing") == []
        finally:
            await pool.execute("TRUNCATE alert_filters")
            af.invalidate()
    run(body)


@needs_db
def test_beaconing_after_the_flow_ended_keeps_its_ports():
    """The call ended 25 minutes before the detector ran (it still sees the rhythm in its 6-hour window): the alert's
    ports must come from the flow itself, not only the last 15 minutes, or a port filter would let it through."""
    from lookingglass import alert_filters as af

    async def body(pool):
        end = NOW - timedelta(minutes=25)
        await db.copy_events([event(end - timedelta(seconds=61 * i), "firewall", severity=6, action="pass",
                                    src_ip="192.168.3.3", dst_ip="104.29.157.21", src_port=50000, dst_port=19318,
                                    proto="udp") for i in range(40)])
        await pool.execute("INSERT INTO alert_filters (name, rules, networks, dst_ports, action) "
                           "VALUES ('Discord voice', '{beaconing}', '192.168.3.3/32', '19294-19344', 'suppress')")
        af.invalidate()
        try:
            await DetectionEngine(Settings()).beaconing()
            assert await rules(pool, "beaconing") == []
        finally:
            await pool.execute("TRUNCATE alert_filters")
            af.invalidate()
        await DetectionEngine(Settings()).beaconing()
        b = await rules(pool, "beaconing")
        assert len(b) == 1 and b[0]["data"]["ports"]["dst"] == [19318]
    run(body)


def test_feed_download_sources():
    from lookingglass.intel import FEEDS
    seen, answers = [], {}

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append((req.method, str(req.url), req.headers.get("Auth-Key")))
        return answers.get(str(req.url), httpx.Response(404))

    async def run(key, name):
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as c:
            return await Intel(Settings(abusech_auth_key=key))._download(c, name, FEEDS[name])

    # ThreatFox: the API with the key in the header
    answers["https://threatfox-api.abuse.ch/api/v1/"] = httpx.Response(200, json={"query_status": "ok", "data": [
        {"ioc": "c2.example.net", "ioc_type": "domain", "threat_type": "botnet_cc", "malware_printable": "X"}]})
    assert asyncio.run(run("k", "threatfox"))[1] == "https://threatfox-api.abuse.ch/api/v1/"
    assert seen[-1] == ("POST", "https://threatfox-api.abuse.ch/api/v1/", "k")
    # without a key it is not even tried (the old download URLs are gone)
    seen.clear()
    with pytest.raises(RuntimeError, match="Auth-Key"):
        asyncio.run(run("", "threatfox"))
    assert not seen
    # a list that moved: the next source is used
    answers["https://check.torproject.org/exit-addresses"] = httpx.Response(
        200, text="ExitNode ABC\nPublished 2026-10-22 10:00:00\nExitAddress 192.0.2.10 2026-10-22 10:05:00\n")
    rows, url = asyncio.run(run("", "tor_exit"))
    assert url == "https://check.torproject.org/exit-addresses" and rows == [("ip", "192.0.2.10", "Tor exit node")]
    # nothing works: every source's answer is in the error
    with pytest.raises(RuntimeError, match=r"ipblocklist_recommended.txt: HTTP 404; .*ipblocklist.txt: HTTP 404"):
        asyncio.run(run("", "feodo"))


def test_own_feed_addresses():
    from lookingglass.app_config import BY_KEY, SettingsError, _coerce
    from lookingglass.intel import FEEDS, parse_sources
    own = parse_sources("# moved lists\nfeodo: https://mirror.example/ipblocklist.txt\n\n"
                        'ThreatFox: POST https://threatfox-api.abuse.ch/api/v2/ {"query": "get_iocs", "days": 3}\n')
    assert own == {"feodo": [{"url": "https://mirror.example/ipblocklist.txt", "custom": True}],
                   "threatfox": [{"url": "https://threatfox-api.abuse.ch/api/v2/", "json": {"query": "get_iocs", "days": 3},
                                  "custom": True}]}
    for bad, msg in (("nope: https://x.example/", "feed name"), ("feodo https://x.example/", "feed name"),
                     ("feodo: ftp://x.example/", "not an http"), ("threatfox: POST https://x.example/ {bad", "JSON")):
        with pytest.raises(ValueError, match=msg):
            parse_sources(bad)
        with pytest.raises(SettingsError, match=msg):  # saving the setting names the wrong line
            _coerce(BY_KEY["intel_sources"], bad)

    seen = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append((req.method, str(req.url), req.headers.get("Auth-Key"), req.content))
        if req.url.host == "mirror.example":
            return httpx.Response(200, text="198.51.100.7\n")
        return httpx.Response(404)

    async def run(sources, name):
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as c:
            return await Intel(Settings(abusech_auth_key="k", intel_sources=sources))._download(c, name, FEEDS[name])

    # yours come first and win; the Auth-Key is not sent to a non-abuse.ch host
    rows, url = asyncio.run(run("feodo: https://mirror.example/ipblocklist.txt", "feodo"))
    assert url == "https://mirror.example/ipblocklist.txt" and rows == [("ip", "198.51.100.7", "botnet command & control server")]
    assert seen == [("GET", "https://mirror.example/ipblocklist.txt", None, b"")]
    # yours fails: the built-in addresses are still tried after it
    seen.clear()
    with pytest.raises(RuntimeError, match=r"your address gone.example/x: HTTP 404; feodotracker"):
        asyncio.run(run("feodo: https://gone.example/x", "feodo"))
    assert [s[1] for s in seen] == ["https://gone.example/x", "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt",
                                    "https://feodotracker.abuse.ch/downloads/ipblocklist.txt"]
    assert seen[1][2] == "k"
    # POST with your body
    seen.clear()
    with pytest.raises(RuntimeError):
        asyncio.run(run('threatfox: POST https://threatfox-api.abuse.ch/api/v2/ {"query": "get_iocs", "days": 3}', "threatfox"))
    assert seen[0][:3] == ("POST", "https://threatfox-api.abuse.ch/api/v2/", "k") and b'"days":3' in seen[0][3].replace(b" ", b"")


def test_blocklist_aliases_setting_and_log_marking():
    from lookingglass.app_config import BY_KEY, SettingsError, _coerce
    from lookingglass.parsers import filterlog
    assert filterlog.parse_blocklist_aliases(Settings().blocklist_aliases) == {
        "CrowdSec": ["crowdsec_blocklists", "crowdsec6_blocklists"], "Q-Feeds": ["__qfeeds_*"]}
    assert filterlog.parse_blocklist_aliases("# mine\nMy list: bad_hosts\n\nmy list2:a b") == {"My list": ["bad_hosts"], "my list2": ["a", "b"]}
    assert filterlog.alias_matches("__qfeeds_malware_ip", ["__qfeeds_*"]) and not filterlog.alias_matches("qfeeds", ["__qfeeds_*"])
    for bad, msg in (("crowdsec_blocklists", "Name: alias"), ("CrowdSec:", "Name: alias"), ("X: a;b", "not an alias name")):
        with pytest.raises(SettingsError, match=msg):
            _coerce(BY_KEY["blocklist_aliases"], bad)
    # the log lines of a rule that uses a blocklist alias are marked - syslog and API pull
    filterlog.BLOCKLIST_RULES.clear()
    filterlog.BLOCKLIST_RULES["abc123"] = "CrowdSec"
    line = "77,,,abc123,igb0,match,block,in,4,0x0,,64,1,0,none,6,tcp,60,45.9.9.9,192.168.1.2,4444,22,0,S,1,,,,"
    assert filterlog.parse(NOW, "fw", line)["data"]["blocklist"] == "CrowdSec"
    assert "blocklist" not in filterlog.parse(NOW, "fw", line.replace("abc123", "other"))["data"]
    ev = filterlog.from_api({"action": "block", "rid": "abc123", "src": "45.9.9.9", "__digest__": "d"}, NOW)
    assert ev["data"]["blocklist"] == "CrowdSec"
    filterlog.BLOCKLIST_RULES.clear()


@needs_db
def test_blocklists_poll_finds_rules_by_alias():
    from lookingglass.opnsense import ApiError, Poller
    from lookingglass.parsers import filterlog

    class FakeApi:
        rules_status = None

        async def get(self, path, **kw):
            if path == "firewall/alias/get_table_size":
                return {"status": "ok", "details": {"crowdsec_blocklists": {"count": 15000}, "crowdsec6_blocklists": {"count": 900},
                                                    "__qfeeds_malware_ip": {"count": 4000}, "bogons": {"count": 99}}}
            if self.rules_status:
                raise ApiError(self.rules_status, "forbidden")
            return {"rules": {"filter rules": {
                '@5(1) block drop in log quick inet from <crowdsec_blocklists:15000> to any label "aaa"': {"evaluations": 900, "packets": 120},
                '@6(2) block drop out log quick inet from any to <crowdsec_blocklists:*> label "bbb"': {"evaluations": 50, "packets": 3},
                '@7(3) block drop in quick inet from <__qfeeds_malware_ip:4000> to any label "ccc"': {"packets": 40},
                '@8(4) pass in quick on igb1 inet from <lan_hosts> to any label "ddd"': {"packets": 9999}}}}

    async def body(pool):
        p = object.__new__(Poller)
        p.settings, p.api = Settings(), FakeApi()
        await p.poll_blocklists()
        bl = await db.get_snapshot("blocklists")
        cs, qf = bl["crowdsec"], bl["q-feeds"]
        assert cs["size"] == 15900 and cs["packets"] == 123 and cs["rids"] == ["aaa", "bbb"]
        assert qf["size"] == 4000 and qf["packets"] == 40 and qf["tables"] == {"__qfeeds_malware_ip": 4000}
        assert filterlog.BLOCKLIST_RULES == {"aaa": "CrowdSec", "bbb": "CrowdSec", "ccc": "Q-Feeds"}
        # renamed aliases: the setting is all it takes
        p.settings = Settings(blocklist_aliases="CrowdSec: crowdsec6_*")
        await p.poll_blocklists()
        assert (await db.get_snapshot("blocklists"))["crowdsec"]["size"] == 900
        # no privilege for the rule list: sizes still read, the marking is kept as it was
        p.settings = Settings()
        await p.poll_blocklists()
        p.api.rules_status = 403
        await p.poll_blocklists()
        cs = (await db.get_snapshot("blocklists"))["crowdsec"]
        assert cs["errors"] == {"rules": 403} and cs["packets"] is None and cs["size"] == 15900
        assert filterlog.BLOCKLIST_RULES == {"aaa": "CrowdSec", "bbb": "CrowdSec", "ccc": "Q-Feeds"}
        filterlog.BLOCKLIST_RULES.clear()
    run(body)


@needs_db
def test_api_pulled_alert_remembers_when_its_events_happened():
    from lookingglass.parsers.security import crowdsec_alert_from_api

    async def body(pool):
        # CrowdSec saw it two days ago, Looking Glass pulls it only now: the alert is new, its event is old
        seen = NOW - timedelta(days=2)
        ev = crowdsec_alert_from_api({"id": 41, "value": "Ip:217.138.199.210", "reason": "firewallservices/pf-scan-multi_ports",
                                      "created": seen.isoformat()})
        await db.insert_events_dedup([ev])
        await DetectionEngine(Settings()).crowdsec_alerts()
        a = await pool.fetchrow("SELECT created_at, data FROM alerts WHERE rule = 'crowdsec'")
        assert a["created_at"] > NOW - timedelta(minutes=5)
        assert a["data"]["events_from"] == a["data"]["events_to"] == seen.strftime("%Y-%m-%dT%H:%M:%S.") + f"{seen.microsecond // 1000:03d}Z"
        # alerts from before: the span is filled in from their events when the schema is applied
        await pool.execute("UPDATE alerts SET data = data - 'events_from' - 'events_to'")
        await db.close()
        await db.connect(DSN)
        data = await db.pool().fetchval("SELECT data FROM alerts WHERE rule = 'crowdsec'")
        assert data["events_from"] == seen.strftime("%Y-%m-%dT%H:%M:%S.") + f"{seen.microsecond // 1000:03d}Z"
    run(body)


@needs_db
def test_tor_relay_behind_a_dns_ntp_redirect_is_not_raised():
    """A LaMetric asks a pool NTP server that is also a Tor relay; the NAT port forward answers it locally. The
    firewall still logs the relay as destination."""
    async def body(pool):
        await pool.execute("INSERT INTO intel_indicators (kind, value, feed, info) VALUES ('ip', '37.48.81.43', 'tor_relay', 'Tor relay')")
        await db.kv_set("intel:version", 2)
        t = NOW - timedelta(minutes=1)
        evs = [event(t, "firewall", severity=6, action="pass", direction="in", src_ip="192.168.20.12",
                     dst_ip="37.48.81.43", dst_port=p, proto="udp") for p in (53, 123)]
        evs.append(event(t, "firewall", severity=6, action="pass", src_ip="192.168.20.13", dst_ip="37.48.81.43",
                         dst_port=9001, proto="tcp"))  # a real Tor connection
        await db.copy_events(evs)
        iot = {"interface": "VLAN_IoT", "protocol": "TCP/UDP", "destination_net": "!RFC1918_Networks", "target": "vlan_iotip"}
        await db.set_snapshot("nat_rules", [{**iot, "destination_port": "domain"}, {**iot, "destination_port": "ntp"}])
        await DetectionEngine(Settings()).threat_intel()
        assert [a["ip"] for a in await rules(pool, "tor")] == ["192.168.20.13"]
        # redirect unknown (no API privilege): raised, with a hint how to let Looking Glass know
        await pool.execute("DELETE FROM alerts")
        await db.set_snapshot("nat_rules", [])
        await db.kv_set("wm:intel", 0)
        await DetectionEngine(Settings()).threat_intel()
        tor = {a["ip"]: a for a in await rules(pool, "tor")}
        assert "Firewall: NAT: Port Forward" in tor["192.168.20.12"]["description"]
        assert "Firewall: NAT: Port Forward" not in tor["192.168.20.13"]["description"]
        # the redirect's own log line ('rdr') is enough too
        await pool.execute("DELETE FROM alerts")
        await db.copy_events([event(t, "firewall", severity=6, action="rdr", src_ip="192.168.20.12", dst_ip="37.48.81.43",
                                    dst_port=p) for p in (53, 123)])
        await db.kv_set("wm:intel", 0)
        await DetectionEngine(Settings()).threat_intel()
        assert [a["ip"] for a in await rules(pool, "tor")] == ["192.168.20.13"]
        await db.set_snapshot("nat_rules", [])
    run(body)


@needs_db
def test_host_sweep_ignores_out_of_state_packets():
    """A TV waking from standby closes sessions the firewall already forgot: blocked FA / RA / PA / A packets to many
    servers on 443 are no sweep. SYNs to many hosts are."""
    async def body(pool):
        flags = ["FA", "FPA", "RA", "PA", "A"]
        await db.copy_events([event(NOW - timedelta(seconds=i), "firewall", severity=4, action="block", src_ip="192.168.2.8",
                                    dst_ip=f"142.251.36.{i}", src_port=40000 + i, dst_port=443, proto="tcp",
                                    data={"tcpflags": flags[i % 5], "label": "Default deny / state violation rule"})
                              for i in range(20)])
        eng = DetectionEngine(Settings())
        await eng.host_sweep()
        await eng.port_scan()
        assert await rules(pool, "host_sweep") == [] and await rules(pool, "port_scan") == []
        await db.copy_events([event(NOW - timedelta(seconds=i), "firewall", severity=4, action="block", src_ip="192.168.2.9",
                                    dst_ip=f"192.168.1.{i + 10}", src_port=50000, dst_port=445, proto="tcp",
                                    data={"tcpflags": "S"}) for i in range(10)])
        await eng.host_sweep()
        assert [r["ip"] for r in await rules(pool, "host_sweep")] == ["192.168.2.9"]
    run(body)


@needs_db
def test_dns_beaconing_to_a_busy_site_is_no_alert():
    """A browser keeping a Google sign-in fresh: accounts.youtube.com every 5 minutes from one PC. Only one device looks
    up that exact name, but many use youtube.com - a normal service, not a hidden C2 domain."""
    async def body(pool):
        beacon = [event(NOW - timedelta(minutes=5 * i), "unbound", severity=6, action="query", src_ip="192.168.3.3",
                        domain="accounts.youtube.com") for i in range(36)]
        await db.copy_events(beacon)
        await DetectionEngine(Settings()).beaconing()
        assert len(await rules(pool, "beaconing")) == 1  # alone it looks like a beacon
        await pool.execute("TRUNCATE alerts")
        await db.copy_events([event(NOW - timedelta(minutes=i), "unbound", severity=6, action="query", src_ip=f"192.168.3.{10 + i}",
                                    domain="www.youtube.com") for i in range(3)])
        await DetectionEngine(Settings()).beaconing()
        assert await rules(pool, "beaconing") == []
    run(body)


@needs_db
def test_qfeeds_hits_count_once_as_evidence():
    """One blocked Q-Feeds hit from a device of yours (a stray link) is Q-Feeds doing its job: no sign of trouble for the
    device's other alerts. A device that keeps coming back is - once: the hits (stored twice, the plugin's event and the
    tagged firewall log line) and the threat_intel_outbound alert made of them are one sign, not three."""
    async def body(pool):
        kw = dict(severity=4, action="block", src_ip="192.168.3.3", dst_ip="178.16.54.129", dst_port=443)
        await db.copy_events([event(NOW, "qfeeds", data={"blocklist": "Q-Feeds"}, **kw),
                              event(NOW, "firewall", data={"blocklist": "Q-Feeds", "label": "Q-feeds LAN"}, **kw)])
        await raise_alert("threat_intel_outbound", "low", "Internal host contacted a listed IP", "qf_out:x",
                          src_ip="192.168.3.3", dst_ip="178.16.54.129")
        ev = await evidence("192.168.3.3", "beaconing")
        assert ev["qfeeds"] == 0 and ev["other_alerts"] == []  # once, blocked: nothing
        # keeps coming back: 6 separate 10-minute periods (each stored twice) and its alert, now rated medium
        await db.copy_events([event(NOW - timedelta(minutes=15 * i), src, data={"blocklist": "Q-Feeds"}, **kw)
                              for i in range(1, 6) for src in ("qfeeds", "firewall")])
        await raise_alert("threat_intel_outbound", "medium", "Internal host contacted a listed IP", "qf_out:x",
                          src_ip="192.168.3.3", dst_ip="178.16.54.129")
        ev = await evidence("192.168.3.3", "beaconing")
        assert ev["qfeeds"] == 6 and ev["other_alerts"] == []
        # an outside address on the list: its hits always count (that address itself is the known-bad one)
        await db.copy_events([event(NOW, "qfeeds", severity=4, action="block", src_ip="91.92.1.1", dst_ip="192.168.3.10")])
        assert (await evidence("91.92.1.1", "port_scan"))["qfeeds"] == 1
    run(body)


@needs_db
def test_suricata_and_crowdsec_evidence_only_when_it_matters():
    """Suricata: a priority 1-2 alert that got through is a sign; a dropped or priority-3 hit only when it keeps happening;
    eve flow / dns / tls records never. CrowdSec / Suricata / threat-intel alerts rated low ("handled") are no sign."""
    async def body(pool):
        ip = "192.168.3.3"
        await db.copy_events([event(NOW, "suricata", severity=6, action=a, src_ip=ip, dst_ip="198.51.100.7", data=d) for a, d in (
            ("flow", {}), ("tls", {}), ("dns", {}),
            ("alert", {"priority": 3}),             # policy / info signature
            ("blocked", {"priority": 1}))])         # IPS dropped it
        await raise_alert("crowdsec", "low", "CrowdSec: ssh-bf", "crowdsec:x", src_ip=ip)
        await raise_alert("ids", "low", "Suricata: ET INFO x", "ids:x", src_ip=ip)
        ev = await evidence(ip, "beaconing")
        assert ev["ids"] == 0 and ev["other_alerts"] == []
        # priority 1 and NOT dropped: a sign
        await db.copy_events([event(NOW, "suricata", severity=2, action="alert", src_ip=ip, data={"priority": 1})])
        assert (await evidence(ip, "beaconing"))["ids"] == 1
        # an internal CrowdSec detection is rated high: a sign
        await raise_alert("crowdsec", "high", "CrowdSec: ssh-bf (INTERNAL)", "crowdsec:y", src_ip=ip)
        assert (await evidence(ip, "beaconing"))["other_alerts"] == ["crowdsec"]
        # priority-3 hits that keep coming (6 separate 10-minute periods): all count
        await db.copy_events([event(NOW - timedelta(minutes=15 * i), "suricata", severity=4, action="alert", src_ip="192.168.3.4",
                                    data={"priority": 3}) for i in range(6)])
        assert (await evidence("192.168.3.4", "beaconing"))["ids"] == 6
    run(body)
