import asyncio
import os

import pytest

from lookingglass import blocking, db
from lookingglass.config import Settings

DSN = os.environ.get("TEST_DATABASE_URL")


def settings(**kw) -> Settings:
    return Settings(opnsense_url="https://192.168.1.1", opnsense_api_key="k", opnsense_api_secret="s",
                    block_alias="LG_block", **kw)


def test_normalise_and_refusals():
    assert blocking.normalise(" 203.0.113.7 ") == "203.0.113.7"
    assert blocking.normalise("203.0.113.7/32") == "203.0.113.7"
    assert blocking.normalise("203.0.113.9/24") == "203.0.113.0/24"
    assert blocking.normalise("2001:DB8::1") == "2001:db8::1"
    with pytest.raises(blocking.BlockError):
        blocking.normalise("example.com")
    s = settings(block_never="198.51.100.0/24")
    blocking.check(s, "203.0.113.7")
    for bad in ("127.0.0.1", "169.254.1.1", "198.51.100.20", "192.168.1.1", "10.0.0.0/8", "0.0.0.0/0"):
        with pytest.raises(blocking.BlockError):
            blocking.check(s, blocking.normalise(bad), allow_internal=True)
    with pytest.raises(blocking.BlockError, match="you are using"):
        blocking.check(s, "203.0.113.7", client_ip="203.0.113.7")
    with pytest.raises(blocking.BlockError, match="internal"):
        blocking.check(s, "192.168.1.50")
    blocking.check(s, "192.168.1.50", allow_internal=True)  # quarantine on request


class FakeAlias:
    """alias_util stand-in: remembers what is in the pf table."""
    table: set = set()
    calls: list = []

    def __init__(self, s, client=None):
        self.name = s.block_alias

    async def info(self):
        return {"exists": True, "type": "external"}

    async def list(self):
        return set(FakeAlias.table)

    async def add(self, a):
        FakeAlias.calls.append(("add", a))
        FakeAlias.table.add(a)

    async def delete(self, a):
        FakeAlias.calls.append(("delete", a))
        FakeAlias.table.discard(a)

    async def close(self):
        pass


@pytest.mark.skipif(not DSN, reason="TEST_DATABASE_URL not set")
def test_block_sync_expiry_and_auto(monkeypatch):
    monkeypatch.setattr(blocking, "Alias", FakeAlias)
    FakeAlias.table, FakeAlias.calls = {"192.0.2.99"}, []  # .99: put there by someone else - never touched

    async def main():
        await db.connect(DSN)
        try:
            pool = db.pool()
            await pool.execute("TRUNCATE blocks, alerts, snapshots")
            s = settings()
            b = await blocking.create(s, "203.0.113.7", 2, "test", by="me")
            assert b["status"] == "active" and b["in_alias"] and "203.0.113.7" in FakeAlias.table
            again = await blocking.create(s, "203.0.113.7", 0, "test", by="me")  # forever wins over 2 hours
            assert again["id"] == b["id"] and again["expires_at"] is None
            # OPNsense rebooted: the table is empty again - the sync puts it back
            FakeAlias.table.discard("203.0.113.7")
            st = await blocking.sync_once(s, FakeAlias(s))
            assert st["added"] == ["203.0.113.7"] and st["foreign"] == 1
            # an expired block is taken out
            await pool.execute("UPDATE blocks SET expires_at = now() - interval '1 minute'")
            st = await blocking.sync_once(s, FakeAlias(s))
            assert st["removed"] == ["203.0.113.7"] and FakeAlias.table == {"192.0.2.99"}
            assert await pool.fetchval("SELECT status FROM blocks") == "expired"
            # automatic: only the internet source of a new alert of the set severity, once
            for ip, sev in (("203.0.113.20", "critical"), ("192.168.1.30", "critical"), ("203.0.113.21", "high")):
                await pool.execute("INSERT INTO alerts (rule, severity, title, fingerprint, src_ip) VALUES "
                                   "('attack_chain', $1, 't', $2, $3::inet)", sev, ip, ip)
            assert await blocking.auto_block(s) == []  # off by default
            s.block_auto = True
            assert await blocking.auto_block(s) == ["203.0.113.20"]
            assert await blocking.auto_block(s) == []  # once per alert
            skipped = await pool.fetchval("SELECT data->'auto_block'->>'skipped' FROM alerts WHERE src_ip = '192.168.1.30'")
            assert skipped == "internal address"
            assert (await blocking.active_for(["203.0.113.20", "203.0.113.21"])).keys() == {"203.0.113.20"}
            bid = await pool.fetchval("SELECT id FROM blocks WHERE ip = '203.0.113.20'")
            out = await blocking.remove(s, bid, by="me")
            assert out["status"] == "removed" and "203.0.113.20" not in FakeAlias.table
            await pool.execute("TRUNCATE blocks, alerts")
        finally:
            await db.close()

    asyncio.run(main())


def test_targets_and_crowdsec_payload():
    from datetime import datetime, timedelta, timezone
    s = settings()
    assert blocking.targets(s) == ["opnsense"] and blocking.configured(s)
    s = settings(block_targets="unifi, crowdsec", crowdsec_lapi_url="http://cs:8080", crowdsec_lapi_machine="lg",
                 crowdsec_lapi_password="p")
    assert blocking.targets(s) == ["crowdsec", "unifi"]
    assert not blocking.uses_alias(s) and blocking.configured(s)  # CrowdSec alone is enough
    assert not blocking.configured(settings(block_targets="crowdsec"))  # no machine login
    # CrowdSec only for internet addresses that are blocked; UniFi only with a MAC
    assert blocking.extra_targets(s, {"ip": "203.0.113.7", "kind": "block", "mac": None}) == ["crowdsec"]
    assert blocking.extra_targets(s, {"ip": "192.168.1.50", "kind": "quarantine", "mac": "aa:bb:cc:00:11:22"}) == ["unifi"]
    assert blocking.extra_targets(s, {"ip": "192.168.1.50", "kind": "block", "mac": None}) == []
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    assert blocking.crowdsec_duration(None) == "87600h"
    assert blocking.crowdsec_duration(now + timedelta(hours=2), now) == "7200s"
    a = blocking.crowdsec_alert("203.0.113.0/24", "7200s", "ban", "alert #4", now)
    d = a["decisions"][0]
    assert d == {"duration": "7200s", "scope": "Range", "value": "203.0.113.0/24", "type": "ban",
                 "scenario": "lookingglass/block", "origin": "lookingglass"}
    assert a["source"]["range"] == "203.0.113.0/24" and a["source"]["ip"] == "" and a["remediation"] is True
    # every field CrowdSec's model marks as required is there
    assert {"capacity", "events", "events_count", "leakspeed", "message", "scenario", "scenario_hash",
            "scenario_version", "simulated", "source", "start_at", "stop_at"} <= a.keys()
    assert blocking.never_quarantine(settings(quarantine_never="192.168.1.0/28, AA-BB-CC-00-11-22"), "192.168.1.5", None)
    assert blocking.never_quarantine(settings(quarantine_never="AA-BB-CC-00-11-22"), "192.168.9.9", "aa:bb:cc:00:11:22")
    assert not blocking.never_quarantine(settings(quarantine_never="192.168.1.5"), "192.168.1.6", None)


class FakeExtra:
    calls: list = []
    fail: set = set()

    def __init__(self, s):
        pass

    async def close(self):
        pass

    async def add(self, target, row):
        if target in FakeExtra.fail:
            raise blocking.BlockError(f"{target} is down")
        FakeExtra.calls.append(("add", target, row["ip"]))

    async def delete(self, target, row):
        FakeExtra.calls.append(("delete", target, row["ip"]))


@pytest.mark.skipif(not DSN, reason="TEST_DATABASE_URL not set")
def test_quarantine_and_extra_targets(monkeypatch):
    monkeypatch.setattr(blocking, "Alias", FakeAlias)
    monkeypatch.setattr(blocking, "Extra", FakeExtra)
    FakeAlias.table, FakeAlias.calls, FakeExtra.calls, FakeExtra.fail = set(), [], [], {"crowdsec"}

    async def main():
        await db.connect(DSN)
        try:
            pool = db.pool()
            await pool.execute("TRUNCATE blocks, alerts, snapshots")
            await pool.execute("DELETE FROM devices WHERE mac = 'aa:bb:cc:00:11:22'")
            await pool.execute("INSERT INTO devices (mac, ip, hostname) VALUES ('aa:bb:cc:00:11:22', '192.168.1.50', 'cam')")
            s = settings(block_targets="opnsense, crowdsec, unifi", crowdsec_lapi_url="http://cs:8080",
                         crowdsec_lapi_machine="lg", crowdsec_lapi_password="p", unifi_url="https://u", unifi_api_key="k")
            with pytest.raises(blocking.BlockError, match="not set up"):
                await blocking.create(s, "192.168.1.50", 0, kind="quarantine")
            s.quarantine_alias = "LG_quarantine"
            with pytest.raises(blocking.BlockError, match="not an internal"):
                await blocking.create(s, "203.0.113.7", 0, kind="quarantine")
            s.quarantine_never = "192.168.1.50"
            with pytest.raises(blocking.BlockError, match="Never quarantine"):
                await blocking.create(s, "192.168.1.50", 0, kind="quarantine")
            s.quarantine_never = ""
            q = await blocking.create(s, "192.168.1.50", 0, "test", by="me", kind="quarantine")
            assert q["kind"] == "quarantine" and q["mac"] == "aa:bb:cc:00:11:22" and q["in_alias"]
            assert q["targets"]["unifi"]["ok"] and "crowdsec" not in q["targets"]
            assert ("add", "unifi", "192.168.1.50") in FakeExtra.calls
            # an internet block: CrowdSec fails now, the sync tries again
            b = await blocking.create(s, "203.0.113.7", 2, "test", by="me")
            assert b["targets"]["crowdsec"]["ok"] is False and "down" in b["targets"]["crowdsec"]["error"]
            st = await blocking.sync_once(s, FakeAlias(s))
            assert st["targets"]["crowdsec"] == {"active": 1, "failed": 1, "error": "crowdsec is down"}
            assert st["quarantine"]["alias"] == "LG_quarantine"
            FakeExtra.fail = set()
            st = await blocking.sync_once(s, FakeAlias(s))
            assert st["targets"]["crowdsec"] == {"active": 1, "failed": 0}
            assert ("add", "crowdsec", "203.0.113.7") in FakeExtra.calls
            n = len(FakeExtra.calls)
            await blocking.sync_once(s, FakeAlias(s))
            assert len(FakeExtra.calls) == n  # nothing to do: no calls
            out = await blocking.remove(s, b["id"], by="me")
            assert out["targets"]["crowdsec"]["removed"] and ("delete", "crowdsec", "203.0.113.7") in FakeExtra.calls
            out = await blocking.remove(s, q["id"], by="me")
            assert ("delete", "unifi", "192.168.1.50") in FakeExtra.calls and out["status"] == "removed"
            # automatic quarantine: only internal sources, only the listed rules
            s.quarantine_auto, s.quarantine_auto_rules = True, "attack_chain"
            await pool.execute(
                "INSERT INTO alerts (rule, severity, title, fingerprint, src_ip) VALUES "
                "('attack_chain', 'critical', 'chain', 'q1', '192.168.1.50'), "
                "('port_scan', 'critical', 'scan', 'q2', '192.168.1.51'), "
                "('attack_chain', 'critical', 'chain', 'q3', '203.0.113.99')")
            assert await blocking.auto_quarantine(s) == ["192.168.1.50"]
            assert await blocking.auto_quarantine(s) == []
            await pool.execute("TRUNCATE blocks, alerts")
            await pool.execute("DELETE FROM devices WHERE mac = 'aa:bb:cc:00:11:22'")
        finally:
            await db.close()

    asyncio.run(main())
