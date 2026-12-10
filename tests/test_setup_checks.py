import asyncio
import os

import pytest

from lookingglass import db, setup_checks
from lookingglass.config import Settings
from lookingglass.parsers.common import event

DSN = os.environ.get("TEST_DATABASE_URL")


@pytest.mark.skipif(not DSN, reason="TEST_DATABASE_URL not set")
def test_channels_and_duplicates():
    async def main():
        await db.connect(DSN)
        try:
            pool = db.pool()
            await pool.execute("TRUNCATE events")  # test database: the check looks at all events of the last 24 hours
            from datetime import datetime, timezone
            now = datetime.now(timezone.utc)
            evs = [
                event(now, "unbound", host="setup-test", severity=6, program="unbound", action="query", domain="a.example", uid="dns:t1"),
                event(now, "unbound", host="setup-test", severity=6, program="unbound", action="query", domain="a.example"),  # syslog copy
                event(now, "nginx", host="setup-test", severity=6, program="nginx", action="http_200", uid="ngx:t1"),
                event(now, "suricata", host="setup-test", severity=6, program="suricata", action="alert", uid="ids:t1"),
            ]
            await db.insert_events_dedup([e for e in evs if e.get("uid")])
            await db.copy_events([e for e in evs if not e.get("uid")])
            await db.set_snapshot("poller_status", {"system": {"ok": True}, "nginx_logs": {"ok": True}, "ids": {"ok": True},
                                                    "crowdsec": {"ok": False, "forbidden": True, "error": "HTTP 403"}})
            res = await setup_checks.run(Settings(opnsense_url="http://x", opnsense_api_key="k", opnsense_api_secret="s"))
            by = {c["id"]: c for c in res["checks"]}
            assert by["dns"]["status"] == "duplicate" and set(by["dns"]["via"]) == {"API", "syslog"}
            assert "nginx" not in by  # the OPNsense nginx plugin is no longer read (SWAG has its own check)
            assert by["ids"]["status"] == "ok" and by["ids"]["via"] == ["API"]
            assert by["crowdsec"]["status"] == "action" and "Privileges" in by["crowdsec"]["todo"][0]
            assert by["api"]["status"] == "info" and "crowdsec" in by["api"]["summary"]
            # Unbound's own service messages via syslog are no query logging - no duplicate
            await pool.execute("DELETE FROM events WHERE host = 'setup-test' AND source = 'unbound' AND uid IS NULL")
            await db.copy_events([event(now, "unbound", host="setup-test", severity=6, program="unbound",
                                        message="[1234:0] info: start of service (unbound 1.22.0).")])
            res = await setup_checks.run(Settings(opnsense_url="http://x", opnsense_api_key="k", opnsense_api_secret="s"))
            assert {c["id"]: c for c in res["checks"]}["dns"]["status"] in ("ok", "info")
        finally:
            await db.pool().execute("DELETE FROM events WHERE host = 'setup-test'")
            await db.pool().execute("DELETE FROM snapshots WHERE key = 'poller_status'")
            await db.close()
    asyncio.run(main())


@pytest.mark.skipif(not DSN, reason="TEST_DATABASE_URL not set")
def test_runs_with_every_integration_configured():
    """Setup & status must not crash whatever is configured (a name clash once broke it with UniFi + behaviour on)."""
    async def main():
        await db.connect(DSN)
        try:
            await db.pool().execute("INSERT INTO device_profile (key, kind, value, first_seen) VALUES ('aa:bb:cc:00:00:01', "
                                    "'country', 'NL', now() - interval '3 days') ON CONFLICT DO NOTHING")
            await db.set_snapshot("unifi:status", {"ok": True, "mode": "classic", "version": "10.0", "sections": {}})
            res = await setup_checks.run(Settings(
                opnsense_url="http://x", opnsense_api_key="k", opnsense_api_secret="s", unifi_url="http://u",
                unifi_api_key="k", ai_base_url="http://a/v1", ai_api_key="k", ai_model="m", smtp_host="m", smtp_from="a@b.c",
                canary_targets="192.168.1.1:23", behavior_enabled=True, exposure_watch=True))
            ids = {c["id"] for c in res["checks"]}
            assert {"behavior", "unifi", "canary"} <= ids
            assert "devices profiled" in next(c["summary"] for c in res["checks"] if c["id"] == "behavior")
            await db.pool().execute("DELETE FROM device_profile")
            await db.pool().execute("DELETE FROM snapshots WHERE key = 'unifi:status'")
        finally:
            await db.close()

    asyncio.run(main())


@pytest.mark.skipif(not DSN, reason="TEST_DATABASE_URL not set")
def test_crowdsec_check_names_the_missing_step():
    from datetime import datetime, timezone

    async def crowdsec(pool):
        res = await setup_checks.run(Settings(opnsense_url="http://x", opnsense_api_key="k", opnsense_api_secret="s"))
        return {c["id"]: c for c in res["checks"]}["crowdsec"]

    def snap(**kw):
        return {"crowdsec": {"name": "CrowdSec", "aliases": ["crowdsec_blocklists", "crowdsec6_blocklists"], "tables": {},
                             "size": 0, "rules": [], "rids": [], "packets": 0, "errors": {}, **kw}}

    async def main():
        await db.connect(DSN)
        try:
            pool = db.pool()
            await pool.execute("TRUNCATE events")
            await db.set_snapshot("poller_status", {"system": {"ok": True}, "crowdsec": {"ok": True}})
            await db.set_snapshot("rule_labels", {"a" * 32: "Allow LAN"})
            await db.set_snapshot("crowdsec_status", {"alerts": 0, "decisions": 0})
            await db.set_snapshot("blocklists", snap(tables={"crowdsec_blocklists": 0}))
            c = await crowdsec(pool)  # no rule uses the aliases, tables empty
            assert c["status"] == "action" and "Create blocklist rules" in c["todo"][0] and "empty" in c["todo"][1]
            assert "0 alerts" in c["summary"]
            rule = {"rid": "b" * 32, "rule": "block drop in log quick inet from <crowdsec_blocklists> to any", "packets": 7, "block": True}
            await db.set_snapshot("blocklists", snap(size=None, rules=[rule], packets=7, errors={"sizes": 403}))
            c = await crowdsec(pool)
            assert c["todo"] == [f"{setup_checks.PRIV}: add 'Firewall: Alias: Edit' to the API user, so the blocklist size can be read."]
            assert "1 rule(s) use crowdsec_blocklists, crowdsec6_blocklists, 7 packets blocked" in c["summary"]
            await db.set_snapshot("blocklists", snap(errors={"rules": 403}, size=18900, packets=None,
                                                     tables={"crowdsec_blocklists": 18000, "crowdsec6_blocklists": 900}))
            c = await crowdsec(pool)  # rule list not readable and no plugin rule by name
            assert "Diagnostics: Firewall statistics" in c["todo"][0]
            await db.set_snapshot("crowdsec_status", {"alerts": 2, "decisions": 1})
            await db.set_snapshot("blocklists", snap(size=18900, rules=[rule], packets=7,
                                                     tables={"crowdsec_blocklists": 18000, "crowdsec6_blocklists": 900}))
            now = datetime.now(timezone.utc)
            await db.copy_events([event(now, "firewall", host="setup-test", severity=6, action="block", src_ip="45.9.9.9",
                                        data={"label": ""})])
            c = await crowdsec(pool)  # rules + full tables, but no logged block
            assert "Enable log for rules" in c["todo"][0] and "no rule name" in c["todo"][1] and "18,900 addresses" in c["summary"]
            await db.copy_events([event(now, "firewall", host="setup-test", severity=6, action="block", src_ip="45.9.9.8",
                                        data={"label": "My own rule", "blocklist": "CrowdSec"})])
            c = await crowdsec(pool)
            assert c["status"] == "ok" and not c["todo"] and "1 blocks by these rules" in c["summary"]
        finally:
            await db.pool().execute("DELETE FROM events WHERE host = 'setup-test'")
            await db.pool().execute("DELETE FROM snapshots WHERE key IN ('poller_status', 'rule_labels', 'crowdsec_status', 'blocklists')")
            await db.close()
    asyncio.run(main())


def test_dropped_data_turns_a_check_to_info():
    import time

    from lookingglass.setup_checks import _flag_dropped

    now = time.time()
    checks = [{"id": "dns", "status": "ok", "summary": "Per-client queries.", "todo": []},
              {"id": "nginx", "status": "ok", "summary": "Access logs.", "todo": []},
              {"id": "unraid1", "status": "ok", "summary": "Connected.", "todo": []},
              {"id": "unifi", "status": "ok", "summary": "Connected.", "todo": []}]
    poller = {"unbound_queries": {"ok": True, "dropped": {"what": "over 1000 DNS queries", "at": now - 300, "times": 3}},
              "nginx_logs": {"ok": True, "dropped": {"what": "old", "at": now - 90000, "times": 1}}}  # over a day: gone
    unraid = {"1": {"sections": {"syslog": {"ok": True, "warning": "syslog rotated", "warned": now},
                                 "container_logs": {"ok": True, "warning": "stdout only"}}}}  # a setup hint, not loss
    _flag_dropped(checks, poller, unraid, {"sections": {"events": {"ok": True}}})
    dns, nginx, unraid_c, unifi = checks
    assert dns["status"] == "info" and "3× in 24 hours" in dns["summary"] and dns["todo"]
    assert nginx["status"] == "ok" and "⚠" not in nginx["summary"]
    assert unraid_c["status"] == "info" and "syslog rotated" in unraid_c["summary"] and "stdout" not in unraid_c["summary"]
    assert unifi["status"] == "ok"


@pytest.mark.skipif(not DSN, reason="TEST_DATABASE_URL not set")
def test_newer_features_are_checked():
    """Container vulnerabilities / changes, upload volume, custom rules, speed test, blocking, AI triage and
    subscription, scheduled reports and PDF each have their own line under Setup & status."""
    async def main():
        await db.connect(DSN)
        pool = db.pool()
        try:
            await pool.execute("TRUNCATE custom_rules, speedtest_results, unraid_servers CASCADE")
            await pool.execute("DELETE FROM kv WHERE key IN ('vulns:status', 'drift:status', 'checks:status', 'ai:subscription')")

            async def by(**kw):
                return {c["id"]: c for c in (await setup_checks.run(Settings(**kw)))["checks"]}
            c = await by()
            for cid in ("vulns", "upload", "custom", "speedtest", "blocking", "pdf"):
                assert cid in c, cid
            assert c["vulns"]["status"] == "optional" and c["speedtest"]["status"] == "optional"
            assert c["custom"]["status"] == "optional" and c["blocking"]["status"] == "optional"
            assert "ai_triage" not in c and "ai_sub" not in c and "scoped_reports" not in c and "drift" not in c
            # switched on, with what is missing
            c = await by(vuln_enabled=True, speedtest_enabled=True, block_targets="opnsense, crowdsec, unifi",
                         quarantine_auto=True, ai_api_key="k", ai_triage=True, pdf_font_path="/nonexistent/font.ttf",
                         report_scopes="broken line")
            assert c["vulns"]["status"] == "action" and "Unraid" in c["vulns"]["summary"]
            assert c["speedtest"]["status"] == "info"
            assert c["blocking"]["status"] == "action"
            for word in ("OPNsense", "CrowdSec", "UniFi", "quarantine"):
                assert word in c["blocking"]["summary"], word
            assert c["ai_triage"]["status"] in ("ok", "info") and c["ai_sub"]["status"] == "info"
            assert c["pdf"]["status"] == "action" and c["scoped_reports"]["status"] == "action"
            # with data
            await pool.execute("INSERT INTO unraid_servers (name, url, api_key) VALUES ('Tower', 'http://t', 'k')")
            await pool.execute("INSERT INTO custom_rules (name, enabled, last_error) VALUES ('good', true, NULL), ('bad one', true, 'boom')")
            await pool.execute("INSERT INTO speedtest_results (error) VALUES ('no answer')")
            await db.kv_set("vulns:status", {"db_error": "download failed"})
            await db.kv_set("drift:status", {"Tower": "no Docker API set up (Settings › Unraid servers)"})
            await db.kv_set("ai:subscription", {"source": "answers", "at": "2026-01-01T00:00:00+00:00", "windows": [
                {"name": "5-hour window", "pct": 91.0, "resets_at": "2999-01-01T00:00:00+00:00"}]})
            c = await by(vuln_enabled=True, speedtest_enabled=True, ai_api_key="k", ai_sub_pause_pct="90",
                         report_scopes="Kids | 7 | tag:kids | a@example.com")
            assert c["vulns"]["status"] == "action" and "download failed" in c["vulns"]["summary"]
            assert c["drift"]["status"] == "action" and "Tower" in c["drift"]["summary"]
            assert c["custom"]["status"] == "action" and "bad one" in c["custom"]["summary"]
            assert c["speedtest"]["status"] == "action" and "no answer" in c["speedtest"]["summary"]
            assert c["ai_sub"]["status"] == "info" and "91% used" in c["ai_sub"]["summary"] and "paused" in c["ai_sub"]["summary"]
            assert c["scoped_reports"]["status"] == "action" and "mail" in c["scoped_reports"]["summary"]
            await db.kv_set("vulns:status", {"last_run": 1796911119.2, "images": 4, "counting": 3})
            await db.kv_set("drift:status", {"Tower": "ok"})
            await pool.execute("UPDATE custom_rules SET last_error = NULL")
            await pool.execute("INSERT INTO speedtest_results (down_mbps, up_mbps) VALUES (940, 95)")
            c = await by(vuln_enabled=True, speedtest_enabled=True)
            assert c["vulns"]["status"] == "ok" and "4 images" in c["vulns"]["summary"]
            assert c["drift"]["status"] == "ok" and c["custom"]["status"] == "ok" and "2 of 2" in c["custom"]["summary"]
            assert c["speedtest"]["status"] == "ok" and "940 Mbit/s down" in c["speedtest"]["summary"]
        finally:
            await pool.execute("TRUNCATE custom_rules, speedtest_results, unraid_servers CASCADE")
            await pool.execute("DELETE FROM kv WHERE key IN ('vulns:status', 'drift:status', 'checks:status', 'ai:subscription')")
            await db.close()
    asyncio.run(main())
