"""Incidents: related alerts as one case - automatic grouping, changes by hand, the combined timeline.

The database tests run only when TEST_DATABASE_URL is set.
"""
import asyncio
import os
from types import SimpleNamespace

import pytest

from lookingglass import db, incidents
from lookingglass.parsers.common import is_internal_ip

DSN = os.environ.get("TEST_DATABASE_URL")
needs_db = pytest.mark.skipif(not DSN, reason="TEST_DATABASE_URL not set")

MAC = "aa:bb:cc:00:00:01"


def settings(**kw):
    return SimpleNamespace(**{"incident_auto": True, "incident_window_hours": 24, "incident_min_alerts": 2,
                              "incident_min_severity": "medium", "incident_auto_close": True,
                              "internal_networks": "", **kw})


def test_subject_of_an_alert():
    dev = {"device": {"mac": MAC.upper(), "hostname": "nas"}}
    sub = lambda **a: incidents.subject_of(a, is_internal_ip)  # noqa: E731
    # one of your own devices: by MAC, whatever address it had
    assert sub(src_ip="192.168.1.20", dst_ip="203.0.113.9", data=dev) == f"device:{MAC}"
    assert sub(src_ip="192.168.1.21", data=None) == "ip:192.168.1.21"  # not in the device list
    # an attacker from the internet: by address, also when the target is yours
    assert sub(src_ip="203.0.113.9", dst_ip="192.168.1.20", data={}) == "ip:203.0.113.9"
    assert sub(src_ip=None, dst_ip="192.168.1.20/32", data={}) == "ip:192.168.1.20"
    # no address (a disk, a backup, a WAN line): never grouped
    assert sub(src_ip=None, dst_ip=None, data={"server_id": 1}) is None
    assert sub(src_ip="not an ip", dst_ip=None, data="odd") is None


def run(body):
    async def main():
        await db.connect(DSN)
        try:
            pool = db.pool()
            await pool.execute("TRUNCATE alerts, alert_comments, incidents, incident_notes, blocks")
            await pool.execute("DELETE FROM devices WHERE mac = $1", MAC)
            await pool.execute("INSERT INTO devices (mac, ip, hostname, ips) VALUES ($1, '192.168.1.20', 'nas', "
                               "'{192.168.1.20,192.168.1.77}')", MAC)
            await body(pool)
        finally:
            await db.pool().execute("TRUNCATE alerts, alert_comments, incidents, incident_notes, blocks")
            await db.pool().execute("DELETE FROM devices WHERE mac = $1", MAC)
            await db.close()
    asyncio.run(main())


async def alert(pool, title, severity="high", src="192.168.1.20", dst=None, device=True, status="open", rule="test", age="1 hour"):
    return await pool.fetchval(
        "INSERT INTO alerts (rule, severity, title, src_ip, dst_ip, status, fingerprint, data, created_at, last_seen) "
        "VALUES ($1, $2, $3, $4::inet, $5::inet, $6, $3, $7, now() - $8::text::interval, now() - $8::text::interval) RETURNING id",
        rule, severity, title, src, dst, status, {"device": {"mac": MAC}} if device else {}, age)


@needs_db
def test_related_alerts_are_grouped_automatically():
    async def body(pool):
        a1 = await alert(pool, "nas beacons")
        lone = await alert(pool, "scan from the internet", src="203.0.113.9", device=False)
        disk = await alert(pool, "disk is full", src=None, device=False)
        # one alert about the device is no incident yet; low ones do not count
        await alert(pool, "nas looked up an odd domain", severity="low", src="192.168.1.77")
        assert await incidents.group_once(settings()) == {"opened": 0, "added": 0}
        # a second one that counts, from another address of the same device: one incident with all three
        a2 = await alert(pool, "nas reached a malware host", severity="critical", src="192.168.1.77", dst="198.51.100.4")
        assert await incidents.group_once(settings()) == {"opened": 1, "added": 3}
        inc = (await incidents.listing())[0]
        assert inc["subject"] == f"device:{MAC}" and inc["auto"] and inc["status"] == "open"
        assert inc["alerts"] == 3 and inc["severity"] == "critical" and inc["title"].startswith("nas: 3 related")
        assert inc["subject_info"]["name"] == "nas" and "192.168.1.77" in inc["subject_info"]["ips"]
        assert await pool.fetchval("SELECT incident_id FROM alerts WHERE id = $1", lone) is None
        assert await pool.fetchval("SELECT incident_id FROM alerts WHERE id = $1", disk) is None
        # a later alert about it joins, whatever its severity; nothing changes when nothing is new
        a3 = await alert(pool, "nas again", severity="info")
        assert await incidents.group_once(settings()) == {"opened": 0, "added": 1}
        assert await incidents.group_once(settings()) == {"opened": 0, "added": 0}
        assert await pool.fetchval("SELECT incident_id FROM alerts WHERE id = $1", a3) == inc["id"]
        # taken out by hand: left alone from then on
        assert await incidents.remove_alerts(inc["id"], [a3], "me") == 1
        assert await incidents.group_once(settings()) == {"opened": 0, "added": 0}
        # closed: a new alert about the device does not reopen it, and one alone opens nothing new
        await incidents.update(inc["id"], "me", status="closed")
        await alert(pool, "nas beacons again")
        assert await incidents.group_once(settings()) == {"opened": 0, "added": 0}
        # switched off, old alerts and closed alerts: nothing
        await alert(pool, "attacker 1", src="203.0.113.9", device=False)
        assert await incidents.group_once(settings(incident_auto=False)) == {"opened": 0, "added": 0}
        assert await incidents.group_once(settings(incident_min_alerts=3)) == {"opened": 0, "added": 0}
        assert await incidents.group_once(settings()) == {"opened": 1, "added": 2}
        assert {i["subject"] for i in await incidents.listing()} == {"ip:203.0.113.9"}
        assert (await incidents.counts()) == {"open": 1, "investigating": 0, "contained": 0, "closed": 1, "active": 1}
        assert a1 and a2
    run(body)


@needs_db
def test_incident_by_hand_status_notes_and_timeline():
    async def body(pool):
        a1 = await alert(pool, "nas beacons", severity="medium")
        a2 = await alert(pool, "nas reached a malware host", severity="high", dst="198.51.100.4")
        other = await alert(pool, "scan", src="203.0.113.9", device=False)
        await pool.execute("INSERT INTO alert_comments (alert_id, author, body) VALUES ($1, 'me', 'looked at it')", a1)
        await pool.execute("INSERT INTO blocks (ip, created_by, reason, status, kind, alert_id) "
                           "VALUES ('192.168.1.20', 'me', 'cut off', 'active', 'quarantine', $1)", a2)
        with pytest.raises(incidents.IncidentError):
            await incidents.create("  ", [], "me")
        iid = await incidents.create("", [a1, a2], "me")
        d = await incidents.detail(iid)
        assert d["title"] == "2 related alerts" and d["subject"] == f"device:{MAC}" and not d["auto"]
        assert [a["id"] for a in d["alert_list"]] == [a2, a1]  # the worst first
        assert d["alerts"] == 2 and d["alerts_open"] == 2 and d["severity"] == "high"
        kinds = [i["kind"] for i in d["timeline"]]
        assert kinds.count("alert") == 2 and "status" in kinds and "block" in kinds
        block = next(i for i in d["timeline"] if i["kind"] == "block")
        assert block["block_kind"] == "quarantine" and block["ip"] == "192.168.1.20"
        assert next(i for i in d["timeline"] if i["kind"] == "alert" and i["id"] == a1)["comments"][0]["body"] == "looked at it"
        assert [i["ts"] for i in d["timeline"]] == sorted((i["ts"] for i in d["timeline"]), reverse=True)

        # notes
        with pytest.raises(incidents.IncidentError):
            await incidents.add_note(iid, " ", "me")
        nid = await incidents.add_note(iid, "pulled the cable", "me")
        d = await incidents.detail(iid)
        assert [n["body"] for n in d["note_list"]] == ["pulled the cable"] and d["notes"] == 1
        assert any(i["kind"] == "note" for i in d["timeline"])
        await incidents.delete_note(nid)
        assert (await incidents.detail(iid))["note_list"] == []

        # an alert moves over from nowhere; a second incident takes one away again
        assert await incidents.add_alerts(iid, [other, a1], "me") == 1
        second = await incidents.create("Something else", [other], "me")
        assert (await incidents.detail(iid))["alerts"] == 2 and (await incidents.detail(second))["subject"] == "ip:203.0.113.9"
        with pytest.raises(incidents.IncidentError):
            await incidents.add_alerts(999999, [a1], "me")

        # rename, status, and closing together with its alerts
        with pytest.raises(incidents.IncidentError):
            await incidents.update(iid, "me", status="nonsense")
        await incidents.update(iid, "me", title="NAS compromised", status="contained")
        d = await incidents.detail(iid)
        assert d["title"] == "NAS compromised" and d["status"] == "contained" and d["closed_at"] is None
        out = await incidents.update(iid, "me", status="closed", close_alerts=True, reason="false_positive")
        assert out["alerts_closed"] == 2
        d = await incidents.detail(iid)
        assert d["status"] == "closed" and d["closed_at"] and d["alerts_open"] == 0
        assert {a["close_reason"] for a in d["alert_list"]} == {"false_positive"}
        history = [i["body"] for i in d["timeline"] if i["kind"] == "status"]
        assert any("contained → closed" in h and "2 open alert(s) closed" in h for h in history)
        assert await pool.fetchval("SELECT status FROM alerts WHERE id = $1", other) == "open"
        await incidents.update(iid, "me", status="open")  # reopened
        assert (await incidents.detail(iid))["closed_at"] is None

        # deleted: the alerts stay, on their own, and are not grouped again
        await incidents.delete(iid)
        with pytest.raises(incidents.IncidentError):
            await incidents.detail(iid)
        assert await pool.fetchval("SELECT count(*) FROM alerts WHERE incident_id IS NULL AND incident_skip") == 2
        assert await pool.fetchval("SELECT count(*) FROM incident_notes WHERE incident_id = $1", iid) == 0

        # housekeeping: a closed incident goes once its alerts are gone
        await incidents.update(second, "me", status="closed")
        await pool.execute("UPDATE incidents SET closed_at = now() - interval '100 days' WHERE id = $1", second)
        await incidents.cleanup(90)
        assert await pool.fetchval("SELECT count(*) FROM incidents") == 1  # its alert is still there
        await pool.execute("DELETE FROM alerts WHERE id = $1", other)
        await incidents.cleanup(90)
        assert await pool.fetchval("SELECT count(*) FROM incidents") == 0
        assert await pool.fetchval("SELECT count(*) FROM incident_notes") == 0
    run(body)


@needs_db
def test_incident_closes_when_all_its_alerts_are_closed():
    async def body(pool):
        a1 = await alert(pool, "nas beacons")
        a2 = await alert(pool, "nas reached a malware host", severity="critical")
        iid = await incidents.create("", [a1, a2], "me")
        empty = await incidents.create("Nothing in it yet", [], "me")
        assert await incidents.close_finished(settings()) == 0  # both alerts open
        await pool.execute("UPDATE alerts SET status = 'closed' WHERE id = $1", a1)
        assert await incidents.close_finished(settings()) == 0  # one still open (acknowledged counts as open)
        await pool.execute("UPDATE alerts SET status = 'acknowledged' WHERE id = $1", a2)
        assert await incidents.close_finished(settings()) == 0
        await pool.execute("UPDATE alerts SET status = 'closed' WHERE id = $1", a2)
        assert await incidents.close_finished(settings(incident_auto_close=False)) == 0  # switched off
        assert await incidents.close_finished(settings()) == 1
        d = await incidents.detail(iid)
        assert d["status"] == "closed" and d["closed_at"]
        assert any("Closed automatically: all 2 alert(s)" in i["body"] for i in d["timeline"] if i["kind"] == "status")
        # the one without alerts stays open; nothing happens twice
        assert (await incidents.detail(empty))["status"] == "open"
        assert await incidents.close_finished(settings()) == 0
        # an alert opened again does not reopen it; new alerts about the device start a new incident
        await pool.execute("UPDATE alerts SET status = 'open' WHERE id = $1", a1)
        assert await incidents.close_finished(settings()) == 0 and (await incidents.detail(iid))["status"] == "closed"
        await alert(pool, "nas beacons again")
        await alert(pool, "nas scans the network")
        assert await incidents.group_once(settings()) == {"opened": 1, "added": 2}
        assert len(await incidents.listing("active")) == 2  # the new one and the empty one
    run(body)
