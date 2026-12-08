"""CPU package temperature is stored on every metrics poll, also while the sensor list is read (it is not in it)."""
import asyncio

from lookingglass import unraid
from lookingglass.config import Settings

METRICS = {"metrics": {"cpu": {"percentTotal": 5, "cpus": []}, "memory": {"percentTotal": 40}, "network": []}}
PKG = {"info": {"cpu": {"packages": {"temp": [38.0], "totalPower": 11.3}}}}


class _Client:
    def __init__(self, server):
        self.docker = None


def _poller(monkeypatch, pkg_answer):
    monkeypatch.setattr(unraid, "UnraidClient", _Client)
    p = unraid.UnraidServerPoller({"id": 7, "name": "nas"}, Settings(), None)
    calls = []

    async def query(q):
        calls.append(q)
        if q == unraid.QUERIES["cpu_pkg"]:
            if isinstance(pkg_answer, Exception):
                raise pkg_answer
            return pkg_answer
        return METRICS

    stored = []

    async def add_metrics(rows):
        stored.extend(rows)

    p.client.query = query

    async def noop(*a, **k):
        return None

    monkeypatch.setattr(p, "snap", noop)
    monkeypatch.setattr(unraid.db, "add_metrics", add_metrics)
    return p, calls, stored


def test_package_temp_every_poll(monkeypatch):
    p, _, stored = _poller(monkeypatch, PKG)
    for _ in range(3):
        asyncio.run(p.poll_metrics())
    assert stored.count(("unraid_temp", "7:CPU package", 38.0)) == 3
    assert stored.count(("unraid_cpu_power_w", "7", 11.3)) == 3


def test_package_temp_unsupported_is_not_asked_every_poll(monkeypatch):
    p, calls, stored = _poller(monkeypatch, unraid.GraphQLError("Cannot query field packages"))
    asyncio.run(p.poll_metrics())
    asyncio.run(p.poll_metrics())
    assert calls.count(unraid.QUERIES["cpu_pkg"]) == 1
    assert "cpu_pkg" not in p.status["sections"]
    assert not [r for r in stored if r[0] == "unraid_temp"]
