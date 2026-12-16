"""OPNsense's CrowdSec plugin using the Docker CrowdSec's Local API: recognised, each alert stored and counted once."""
import asyncio
import os
from datetime import datetime, timedelta, timezone

import pytest

from lookingglass import crowdsec_shared, db, rollup
from lookingglass.config import Settings
from lookingglass.crowdsec_lapi import alert_events
from lookingglass.parsers.security import crowdsec_alert_from_api, crowdsec_decision_from_api

DSN = os.environ.get("TEST_DATABASE_URL")
BOTH = dict(opnsense_url="https://fw.test", opnsense_api_key="k", opnsense_api_secret="s",
            crowdsec_lapi_url="http://cs:8080", crowdsec_lapi_machine="lg", crowdsec_lapi_password="pw")


def lapi_alert(aid, ip, did, scenario="crowdsecurity/http-probing", ts=None):
    ts = (ts or datetime.now(timezone.utc) - timedelta(minutes=30)).isoformat()
    return {"id": aid, "scenario": scenario, "created_at": ts, "start_at": ts, "events_count": 5,
            "source": {"ip": ip, "scope": "Ip", "value": ip, "cn": "NL"},
            "decisions": [{"id": did, "type": "ban", "scope": "Ip", "value": ip, "origin": "crowdsec", "duration": "4h"}]}


def plugin_rows(aid, ip, did, scenario="crowdsecurity/http-probing"):
    """The same alert and decision as the OPNsense plugin lists them (cscli on OPNsense against that Local API)."""
    ts = (datetime.now(timezone.utc) - timedelta(minutes=30)).isoformat()
    return (crowdsec_alert_from_api({"id": aid, "value": f"Ip:{ip}", "reason": scenario, "created": ts}),
            crowdsec_decision_from_api({"id": did, "scope_value": f"Ip:{ip}", "reason": scenario, "action": "ban",
                                        "source": "crowdsec", "expiration": "3h59m"}))


def test_event_key_matches_both_sides():
    a, d = plugin_rows(41, "203.0.113.7", 90)
    assert crowdsec_shared.event_key(a) == "a|41|203.0.113.7" and crowdsec_shared.event_key(d) == "d|90|203.0.113.7"
    assert crowdsec_shared.mode(Settings(crowdsec_shared_lapi="YES")) == "docker"  # the first version's "yes"
    # which one is the Local API: the setting, or auto - where the Docker CrowdSec's Local API URL points
    assert crowdsec_shared.primary(Settings(**BOTH)) == "docker"
    assert crowdsec_shared.primary(Settings(**{**BOTH, "crowdsec_lapi_url": "http://FW.test:8080"})) == "opnsense"
    assert crowdsec_shared.primary(Settings(**BOTH, crowdsec_shared_lapi="opnsense")) == "opnsense"
    assert not crowdsec_shared.possible(Settings(opnsense_url="https://fw.test", opnsense_api_key="k", opnsense_api_secret="s"))


@pytest.mark.skipif(not DSN, reason="TEST_DATABASE_URL not set")
def test_shared_local_api_is_recognised_and_counted_once():
    from lookingglass.dashboards import run_dashboard

    async def main():
        await db.connect(DSN)
        pool = db.pool()
        try:
            await pool.execute("TRUNCATE events, event_uids, alerts, event_rollup")
            await pool.execute("DELETE FROM snapshots WHERE key = $1", crowdsec_shared.KEY)
            crowdsec_shared._cache = (0.0, {})
            await pool.execute("UPDATE event_rollup_state SET upto = 0, seen = 0")
            pairs = [(41, "203.0.113.7", 90), (42, "198.51.100.8", 91), (43, "192.0.2.9", 92)]
            lapi = [ev for aid, ip, did in pairs for ev in alert_events(lapi_alert(aid, ip, did))]
            plugin = [ev for aid, ip, did in pairs for ev in plugin_rows(aid, ip, did)]
            # before it was recognised: the plugin's copies were stored too, and already counted hourly
            await db.copy_events(lapi + plugin)
            while await rollup.step():
                pass
            await rollup.step()
            before = await pool.fetchval("SELECT sum(n) FROM event_rollup WHERE source = 'crowdsec'")
            assert before == 12
            settings = Settings(**BOTH)
            assert not await crowdsec_shared.is_shared(settings)
            # a pull of the plugin: the same ids for the same addresses -> one Local API, the copies go
            assert await crowdsec_shared.sync(settings, plugin)
            assert await crowdsec_shared.is_shared(settings) and await crowdsec_shared.shared_primary(settings) == "docker"
            left = await pool.fetch("SELECT program, count(*) n FROM events WHERE source = 'crowdsec' GROUP BY 1")
            assert {r["program"]: r["n"] for r in left} == {"crowdsec-lapi": 6}
            assert await pool.fetchval("SELECT sum(n) FROM event_rollup WHERE source = 'crowdsec'") == 6
            state = await db.get_snapshot(crowdsec_shared.KEY)
            assert state["shared"] and state["matched"] == 6 and state["removed"] == 6 and state["cleaned"]
            # later pulls: still shared, nothing more to remove
            assert await crowdsec_shared.sync(settings, plugin)
            # the Threats › CrowdSec page reads the Local API's events, each alert once
            thr = {p["id"]: p for p in (await run_dashboard("threats", 24, tab="crowdsec", shared_cs="docker"))["panels"]}
            assert not [p["error"] for p in thr.values() if p.get("error")]
            assert thr["cs_kpi"]["rows"][0]["Alerts"] == 3
            assert "not_program" not in thr["cs_kpi"]["drill"]["tiles"]["Alerts"]
            # Unban only where the Local API is: the Docker one here, so not in OPNsense's Active bans list
            unban = lambda p: any(c[2:3] == ["unban"] for c in p["cols"])  # noqa: E731
            assert not unban(thr["cs_bans"]) and "unban_by" not in thr["cs_bans"]
            swag = {p["id"]: p for p in (await run_dashboard("swag", 24, tab="crowdsec", shared_cs="docker"))["panels"]}
            assert unban(swag["csl_active"])
            # OPNsense's is the Local API: the other way round
            thr = {p["id"]: p for p in (await run_dashboard("threats", 24, tab="crowdsec", shared_cs="opnsense"))["panels"]}
            swag = {p["id"]: p for p in (await run_dashboard("swag", 24, tab="crowdsec", shared_cs="opnsense"))["panels"]}
            assert unban(thr["cs_bans"]) and not unban(swag["csl_active"])
            # two CrowdSecs: both lists keep their button
            thr = {p["id"]: p for p in (await run_dashboard("threats", 24, tab="crowdsec"))["panels"]}
            assert unban(thr["cs_bans"])
            # switched off: kept apart again (and the Threats page reads only the plugin's events - none now)
            assert not await crowdsec_shared.is_shared(Settings(**BOTH, crowdsec_shared_lapi="no"))
            thr = {p["id"]: p for p in (await run_dashboard("threats", 24, tab="crowdsec"))["panels"]}
            assert thr["cs_kpi"]["rows"][0]["Alerts"] == 0
        finally:
            await pool.execute("TRUNCATE events, event_uids, alerts, event_rollup")
            await pool.execute("DELETE FROM snapshots WHERE key = $1", crowdsec_shared.KEY)
            await db.close()
    asyncio.run(main())


@pytest.mark.skipif(not DSN, reason="TEST_DATABASE_URL not set")
def test_two_separate_crowdsecs_stay_apart():
    async def main():
        await db.connect(DSN)
        pool = db.pool()
        try:
            await pool.execute("TRUNCATE events, event_uids, alerts")
            await pool.execute("DELETE FROM snapshots WHERE key = $1", crowdsec_shared.KEY)
            crowdsec_shared._cache = (0.0, {})
            # each numbers its alerts itself: id 41 here is another address there
            lapi = [ev for i in range(25) for ev in alert_events(lapi_alert(100 + i, f"203.0.113.{i + 1}", 500 + i))]
            await db.copy_events(lapi)
            plugin = [ev for i in range(25) for ev in plugin_rows(100 + i, f"198.51.100.{i + 1}", 500 + i)]
            settings = Settings(**BOTH)
            assert not await crowdsec_shared.sync(settings, plugin)
            assert (await db.get_snapshot(crowdsec_shared.KEY))["shared"] is False
            assert not await crowdsec_shared.is_shared(settings)
            # set by hand: shared, whatever the ids say
            forced = Settings(**BOTH, crowdsec_shared_lapi="opnsense")
            assert await crowdsec_shared.sync(forced, plugin) and await crowdsec_shared.shared_primary(forced) == "opnsense"
        finally:
            await pool.execute("TRUNCATE events, event_uids, alerts")
            await pool.execute("DELETE FROM snapshots WHERE key = $1", crowdsec_shared.KEY)
            await db.close()
    asyncio.run(main())


@pytest.mark.skipif(not DSN, reason="TEST_DATABASE_URL not set")
def test_ai_crowdsec_status(monkeypatch):
    import json as _json

    from lookingglass import ai, config

    until = (datetime.now(timezone.utc) + timedelta(hours=3)).isoformat()
    settings = Settings(**BOTH, crowdsec_shared_lapi="docker")
    monkeypatch.setattr(config, "get_settings", lambda: settings)

    async def main():
        await db.connect(DSN)
        pool = db.pool()
        try:
            await pool.execute("TRUNCATE events, event_uids")
            crowdsec_shared._cache = (0.0, {})
            await db.set_snapshot("crowdsec_lapi_decisions", [
                {"id": 1, "value": "203.0.113.7", "type": "ban", "scenario": "crowdsecurity/http-probing", "origin": "crowdsec",
                 "until": until, "country": "NL"},
                {"id": 2, "value": "203.0.113.7", "type": "ban", "scenario": "crowdsecurity/appsec-vpatch", "origin": "crowdsec",
                 "until": until, "country": "NL"},
                {"id": 3, "value": "198.51.100.8", "type": "captcha", "scenario": "crowdsecurity/ssh-bf", "origin": "cscli"}])
            await db.set_snapshot("crowdsec_decisions", [{"id": 1, "lg_value": "203.0.113.7", "reason": "crowdsecurity/http-probing"}])
            await db.copy_events(alert_events(lapi_alert(41, "203.0.113.7", 1)))
            out = _json.loads(await ai.run_tool("crowdsec_status", {}))
            assert out["shared_local_api"]["shared"] and out["shared_local_api"]["local_api"] == "docker"
            bans = out["active_bans_docker"]
            assert "active_bans_opnsense" not in out  # shared: the same decisions are not listed twice
            assert (bans["decisions"], bans["addresses"]) == (3, 2)
            first = next(b for b in bans["bans"] if b["value"] == "203.0.113.7")
            assert first["scenarios"] == ["crowdsecurity/appsec-vpatch", "crowdsecurity/http-probing"] and first["decisions"] == 2
            assert out["alerts_24h_by_scenario"][0]["scenario"] == "crowdsecurity/http-probing"
            one = _json.loads(await ai.run_tool("crowdsec_status", {"ip": "198.51.100.8"}))
            assert [b["value"] for b in one["active_bans_docker"]["bans"]] == ["198.51.100.8"] and "metrics" not in one
        finally:
            await pool.execute("TRUNCATE events, event_uids")
            await pool.execute("DELETE FROM snapshots WHERE key IN ('crowdsec_lapi_decisions', 'crowdsec_decisions')")
            await db.close()
    asyncio.run(main())
