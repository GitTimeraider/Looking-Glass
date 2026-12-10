"""Speed test, network map and world map (speedtest.py, netmap.py, web/infra_routes.py)."""
import asyncio
import json
import pathlib

import httpx
import pytest

from lookingglass import netmap, speedtest
from lookingglass.config import Settings
from lookingglass.web import infra_routes


def test_dig_and_units():
    doc = {"download": {"bandwidth": 12_500_000}, "end": {"streams": [{"bps": 5e8}]}}
    assert speedtest.dig(doc, "download.bandwidth") == 12_500_000
    assert speedtest.dig(doc, "end.streams[0].bps") == 5e8
    assert speedtest.dig(doc, "end.streams[3].bps") is None and speedtest.dig(doc, "nope.x") is None
    assert speedtest.to_mbps(12_500_000, "byte/s") == 100.0
    assert speedtest.to_mbps(5e8, "bit/s") == 500.0 and speedtest.to_mbps("x", "bit/s") is None
    assert speedtest.jitter_of([10, 12, 11]) == 1.5 and speedtest.jitter_of([10]) is None


def test_command_output():
    s = Settings()
    out = speedtest.parse_command_output(s, 'noise\n' + json.dumps(
        {"download": {"bandwidth": 12_500_000, "bytes": 100}, "upload": {"bandwidth": 2_500_000, "bytes": 50},
         "ping": {"latency": 9.123, "jitter": 1.2}, "server": {"name": "Somewhere"}}))
    assert out["down_mbps"] == 100.0 and out["up_mbps"] == 20.0 and out["ping_ms"] == 9.123
    assert out["server"] == "Somewhere" and out["bytes_used"] == 150
    # another program: iperf3-like fields in bits per second
    s = Settings(speedtest_cmd_download_key="end.sum_received.bits_per_second", speedtest_cmd_download_unit="bit/s",
                 speedtest_cmd_upload_key="", speedtest_cmd_ping_key="", speedtest_cmd_jitter_key="",
                 speedtest_cmd_server_key="", speedtest_cmd_bytes_keys="end.sum_received.bytes")
    out = speedtest.parse_command_output(s, json.dumps({"end": {"sum_received": {"bits_per_second": 9.4e8, "bytes": 7}}}))
    assert out["down_mbps"] == 940.0 and out["up_mbps"] is None and out["bytes_used"] == 7
    with pytest.raises(speedtest.SpeedtestError, match="no JSON"):
        speedtest.parse_command_output(Settings(), "command not found")
    with pytest.raises(speedtest.SpeedtestError, match="Top-level fields: speed"):
        speedtest.parse_command_output(Settings(), '{"speed": 1}')


def test_schedule():
    s = Settings(speedtest_enabled=False)
    assert speedtest.due(s, None, 1000.0, 0)[0] is False
    s = Settings(speedtest_enabled=True, speedtest_interval_min=60, speedtest_hours="1-6", speedtest_monthly_cap_gb=1)
    assert speedtest.due(s, None, 1e9, 0, hour=3) == (True, "")
    ok, why = speedtest.due(s, None, 1e9, 0, hour=12)
    assert not ok and "allowed hours" in why
    ok, why = speedtest.due(s, 1e9 - 600, 1e9, 0, hour=3)
    assert not ok and "50 minute" in why
    assert speedtest.due(s, 1e9 - 3600, 1e9, 0, delay=300, hour=3)[0] is False  # the random delay
    ok, why = speedtest.due(s, None, 1e9, 1_000_000_000, hour=3)
    assert not ok and "monthly limit" in why


def test_slow_verdict():
    assert speedtest.slow_verdict([100, 110, 500], 500, 60, 2) == (True, 300.0)
    assert speedtest.slow_verdict([400, 110, 100], 500, 60, 2)[0] is False  # the newest is fine again
    assert speedtest.slow_verdict([100], 500, 60, 2)[0] is False            # not enough tests yet
    assert speedtest.slow_verdict([None, 100, 90], 500, 60, 2)[0] is True   # a test without this direction is skipped
    assert speedtest.slow_verdict([1, 1], None, 60, 2) == (False, None)     # nothing to compare with


def test_http_method(monkeypatch):
    seen = {"up": 0, "paths": []}

    async def handler(request: httpx.Request) -> httpx.Response:
        seen["paths"].append(request.url.path)
        if request.url.host == "dead.example":
            raise httpx.ConnectError("refused")
        if request.method == "POST":
            seen["up"] += len(await request.aread())
            return httpx.Response(200)
        n = int(request.url.params.get("bytes", 0))

        async def body():
            left = n
            while left > 0:
                yield bytes(min(left, 65536))
                left -= 65536
        return httpx.Response(200, content=body())

    monkeypatch.setattr(speedtest, "_client", lambda s: httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    s = Settings(speedtest_download_urls="https://dead.example/d?bytes={bytes}, https://ok.example/d?bytes={bytes}",
                 speedtest_upload_urls="https://ok.example/up", speedtest_ping_urls="", speedtest_download_mb=2,
                 speedtest_upload_mb=1, speedtest_streams=2, speedtest_duration_s=5, speedtest_ping_count=3)
    out = asyncio.run(speedtest.http_test(s))
    assert out["server"] == "ok.example" and out["down_mbps"] > 0 and out["up_mbps"] > 0 and out["ping_ms"] is not None
    assert out["detail"]["down_bytes"] == 2_000_000 and seen["up"] == 1_000_000 == out["detail"]["up_bytes"]
    assert out["bytes_used"] == 3_000_000
    assert any("dead.example" in t for t in out["detail"]["tried"])  # the first address failed and was skipped
    s.speedtest_upload_mb = 0
    assert "up_mbps" not in asyncio.run(speedtest.http_test(s))
    s.speedtest_download_urls = s.speedtest_upload_urls = ""
    with pytest.raises(speedtest.SpeedtestError, match="no download or upload address"):
        asyncio.run(speedtest.http_test(s))


def test_network_tree():
    infra = [{"mac": "aa:01", "name": "Gateway", "kind": "gateway", "state": "online"},
             {"mac": "aa:02", "name": "Switch", "kind": "switch", "state": "online", "uplink_mac": "aa:01"},
             {"mac": "aa:03", "name": "AP", "kind": "access point", "state": "offline", "uplink_mac": "aa:02"},
             {"mac": "aa:04", "name": "Mesh A", "kind": "access point", "state": "online", "uplink_mac": "aa:05"},
             {"mac": "aa:05", "name": "Mesh B", "kind": "access point", "state": "online", "uplink_mac": "aa:04"}]
    clients = [{"mac": "c1", "ip": "192.168.1.10", "hostname": "nas", "wired": True, "sw_mac": "aa:02", "port": 4},
               {"mac": "c2", "ip": "192.168.1.11", "hostname": "phone", "wired": False, "ap_mac": "aa:03"},
               {"mac": "c3", "ip": "192.168.1.12", "hostname": "old", "wired": True, "switch": "Switch"},  # by name
               {"mac": "c4", "ip": "192.168.1.13", "hostname": "lost", "wired": True}]
    known = [{"mac": "c1", "ip": "192.168.1.10", "hostname": "NAS (renamed)", "tags": ["servers"], "alerts": 2, "worst": "high", "online": True},
             {"mac": "d1", "ip": "192.168.5.5", "hostname": "cam", "interface": "IOT", "online": True, "tags": ["iot"]},
             {"mac": "d2", "ip": "192.168.5.6", "hostname": "gone", "interface": "IOT", "online": False}]
    out = netmap.tree(infra, clients, known)
    root = out["root"]
    by = {}

    def walk(n, parent=None):
        by[n["id"]] = (n, parent)
        for c in n.get("children", []):
            walk(c, n["id"])
    walk(root)
    assert by["aa:01"][1] == "internet" and by["aa:02"][1] == "aa:01" and by["aa:03"][1] == "aa:02"
    assert by["aa:04"][1] == "internet" and by["aa:05"][1] == "internet"  # a loop of uplinks does not hang
    assert root["children"][0]["id"] == "aa:01"  # the gateway first
    assert by["c1"][1] == "aa:02" and by["c2"][1] == "aa:03" and by["c3"][1] == "aa:02" and by["c4"][1] == "unknown"
    assert by["c1"][0]["name"] == "NAS (renamed)" and by["c1"][0]["tags"] == ["servers"] and by["c1"][0]["worst"] == "high"
    assert by["d1"][1] == "if:IOT" and "d2" not in by and out["counts"]["offline"] == 1
    assert by["aa:03"][0]["online"] is False
    out = netmap.tree(infra, clients, known, show_offline=True, max_clients=3,
                      hide=lambda ips, mac, tags: "iot" in (tags or []))
    assert out["counts"]["hidden"] == 1 and out["counts"]["cut"] == 2 and out["counts"]["clients"] == 3
    # without UniFi: everything hangs under its OPNsense interface
    out = netmap.tree([], [], known)
    assert [c["id"] for c in out["root"]["children"]] == ["if:unknown", "if:IOT"] or \
        {c["id"] for c in out["root"]["children"]} == {"if:unknown", "if:IOT"}


def test_world_map_file_and_views():
    world = json.loads((pathlib.Path(infra_routes.__file__).parent / "static" / "world.json").read_text())
    c = world["countries"]
    assert len(c) > 200 and c["NL"]["n"] == "Netherlands" and c["NL"]["d"].startswith("M")
    assert "d" not in c["SG"] and len(c["SG"]["c"]) == 2  # too small to draw: a dot
    assert "AQ" not in c
    for cc, v in c.items():
        assert len(cc) == 2 and 0 <= v["c"][0] <= world["w"] and 0 <= v["c"][1] <= world["h"]
    assert Settings().geo_default_view in infra_routes.GEO_VIEWS
    from lookingglass import feature_config
    field = next(f for f in feature_config.FIELDS if f["key"] == "geo_default_view")
    assert set(field["choices"]) == set(infra_routes.GEO_VIEWS)
