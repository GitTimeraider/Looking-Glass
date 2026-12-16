"""Stopping / pausing an Unraid container from Looking Glass: what is refused, the call to Unraid, what is remembered.

The database tests run only when TEST_DATABASE_URL is set.
"""
import asyncio
import os

import pytest

from lookingglass import container_actions as ca
from lookingglass import db
from lookingglass.config import Settings

DSN = os.environ.get("TEST_DATABASE_URL")
needs_db = pytest.mark.skipif(not DSN, reason="TEST_DATABASE_URL not set")

CID = "0123456789abcdef" * 4


def ctr(name="app", state="RUNNING", cid="c1"):
    return {"id": f"srv1:{cid}", "names": [f"/{name}"], "image": "x", "state": state, "status": "Up", "autoStart": True}


def test_what_is_refused():
    s = Settings(unraid_container_actions=True, unraid_container_never="postgres*, SWAG\nvpn")
    ca.check(s, ctr(), "stop", hostname="tower")
    ca.check(s, ctr(state="PAUSED"), "stop", hostname="tower")
    ca.check(s, ctr(state="EXITED"), "start", hostname="tower")
    ca.check(s, ctr(state="PAUSED"), "unpause", hostname="tower")
    for name in ("postgres-lg", "swag", "vpn"):
        with pytest.raises(ca.ContainerActionError, match="never stop"):
            ca.check(s, ctr(name), "stop", hostname="tower")
        with pytest.raises(ca.ContainerActionError, match="never stop"):
            ca.check(s, ctr(name), "pause", hostname="tower")
        ca.check(s, ctr(name, "EXITED"), "start", hostname="tower")  # starting is always allowed
    # the container Looking Glass runs in: its host name is the start of its id
    me = ctr("looking-glass", cid=CID)
    assert ca.is_self(me, CID[:12]) and not ca.is_self(me, "tower") and not ca.is_self(ctr(), "c1")
    with pytest.raises(ca.ContainerActionError, match="itself"):
        ca.check(s, me, "stop", hostname=CID[:12])
    # the wrong state, an unknown action
    with pytest.raises(ca.ContainerActionError, match="exited"):
        ca.check(s, ctr(state="EXITED"), "stop", hostname="tower")
    with pytest.raises(ca.ContainerActionError, match="running"):
        ca.check(s, ctr(), "start", hostname="tower")
    with pytest.raises(ca.ContainerActionError, match="Unknown action"):
        ca.check(s, ctr(), "remove", hostname="tower")


def test_errors_say_what_to_change():
    assert "Docker permission" in ca._explain(Exception("Forbidden resource"))
    assert "Update Unraid" in ca._explain(Exception('Cannot query field "pause" on type "DockerMutations".'))
    assert ca._explain(Exception("boom")) == "boom"


class FakeClient:
    def __init__(self, containers, fail=None):
        self.containers, self.fail, self.calls = containers, fail, []

    async def query(self, q, variables=None):
        if not q.lstrip().startswith("mutation"):
            return {"docker": {"containers": self.containers}}
        if self.fail:
            raise self.fail
        field = next(f for f in ("unpause", "pause", "stop", "start") if f + "(" in q)
        self.calls.append((field, variables["id"]))
        c = next(x for x in self.containers if x["id"] == variables["id"])
        c["state"] = {"stop": "EXITED", "pause": "PAUSED", "start": "RUNNING", "unpause": "RUNNING"}[field]
        c["status"] = "Exited (0) now" if field == "stop" else "Up 1 second"
        return {"docker": {field: {k: c[k] for k in ("id", "names", "image", "state", "status")}}}


@needs_db
def test_stop_and_start_a_container():
    from lookingglass.unraid import UnraidServerPoller

    async def main():
        await db.connect(DSN)
        try:
            pool = db.pool()
            await pool.execute("TRUNCATE alerts, alert_comments")
            await pool.execute("DELETE FROM unraid_servers WHERE name = 'ActionTower'")
            sid = await pool.fetchval("INSERT INTO unraid_servers (name, url, api_key, verify_ssl) "
                                      "VALUES ('ActionTower', 'http://tower', 'k', false) RETURNING id")
            await pool.execute("DELETE FROM snapshots WHERE key LIKE $1", f"unraid:{sid}:%")
            aid = await pool.fetchval("INSERT INTO alerts (rule, severity, title, fingerprint) "
                                      "VALUES ('unraid_container_errors', 'high', 'app logs errors', 'x') RETURNING id")
            listed = [ctr("app"), ctr("db", cid="c2")]
            await db.set_snapshot(f"unraid:{sid}:docker", [dict(c) for c in listed])
            client = FakeClient(listed)
            on = Settings(unraid_container_actions=True, unraid_container_never="db")

            # switched off (the default), unknown server / container, protected container, a read-only API key
            with pytest.raises(ca.ContainerActionError, match="switched off"):
                await ca.run(Settings(), sid, "app", "stop", client=client)
            with pytest.raises(ca.ContainerActionError, match="does not exist"):
                await ca.run(on, 987654, "app", "stop", client=client)
            with pytest.raises(ca.ContainerActionError, match="no container named"):
                await ca.run(on, sid, "nope", "stop", client=client)
            with pytest.raises(ca.ContainerActionError, match="never stop"):
                await ca.run(on, sid, "db", "stop", client=client)
            with pytest.raises(ca.ContainerActionError, match="Docker permission"):
                await ca.run(on, sid, "app", "stop", client=FakeClient(listed, fail=Exception("Forbidden resource")))
            assert client.calls == [] and await ca.held(sid) == {}

            out = await ca.run(on, sid, "/app", "stop", by="me", reason="broken into", alert_id=aid, client=client,
                               hostname="tower")
            assert out["done"] == "stopped" and out["state"] == "EXITED" and out["server"] == "ActionTower"
            assert client.calls == [("stop", "srv1:c1")]
            held = await ca.held(sid)
            assert held["app"]["by"] == "me" and held["app"]["action"] == "stop" and held["app"]["alert_id"] == aid
            # the Docker tab shows it at once; the alert says what was done
            assert [c["state"] for c in await db.get_snapshot(f"unraid:{sid}:docker")] == ["EXITED", "RUNNING"]
            assert "stopped from Looking Glass. broken into" in await pool.fetchval(
                "SELECT body FROM alert_comments WHERE alert_id = $1", aid)

            # stopped on purpose: no "container is stopped" alert, however long it lasts
            p = UnraidServerPoller({"id": sid, "name": "ActionTower", "url": "http://tower", "api_key": "k",
                                    "verify_ssl": False}, Settings(unraid_container_grace=1), None)
            p.boot_at, p.reachable_since = 1, 1
            t = 1_000_000.0
            for i in range(3):
                await p.check_containers(listed, now=t + i * 600)
            assert await pool.fetchval("SELECT count(*) FROM alerts WHERE rule = 'unraid_container_down'") == 0

            # started again from here: no longer held; a container that stops by itself does alert
            out = await ca.run(on, sid, "app", "start", by="me", client=client)
            assert out["done"] == "started" and await ca.held(sid) == {}
            listed[0]["state"] = "EXITED"
            for i in range(3, 6):
                await p.check_containers(listed, now=t + i * 600)
            assert await pool.fetchval("SELECT count(*) FROM alerts WHERE rule = 'unraid_container_down'") == 1

            # paused here, resumed in Unraid itself: the poller sees it running and lets go of it
            listed[0]["state"] = "RUNNING"
            await ca.run(on, sid, "app", "pause", by="me", client=client)
            assert (await ca.held(sid))["app"]["action"] == "pause"
            listed[0]["state"] = "RUNNING"
            await p.check_containers(listed, now=t + 7 * 600)
            assert await ca.held(sid) == {}
        finally:
            await db.pool().execute("DELETE FROM unraid_servers WHERE name = 'ActionTower'")
            await db.pool().execute("TRUNCATE alerts, alert_comments")
            await db.close()
    asyncio.run(main())
