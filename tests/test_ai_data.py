"""The AI analyst can find and read everything Looking Glass stores (ai_data.py)."""
import ast
import asyncio
import importlib
import json
import os
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from lookingglass import ai, ai_data, ai_sql, db, packages
from lookingglass.config import Settings

DSN = os.environ.get("TEST_DATABASE_URL")
needs_db = pytest.mark.skipif(not DSN, reason="TEST_DATABASE_URL not set")
CODE = sorted(Path("lookingglass").glob("*.py"))

# tables the analyst can read but is not told about: bookkeeping without a meaning of its own
INTERNAL_TABLES = {"event_uids", "event_rollup_state", "backup_runs_removed", "period_results", "ai_api_models",
                   "ai_chats"}  # ai_chats: earlier conversations, possibly of another user


def _pattern(node):
    """A text or f-string in the code as a pattern: the variable parts are '*'."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        return "".join(v.value if isinstance(v, ast.Constant) else "*" for v in node.values)
    return None


def _loop_values(func, name):
    """The constants a loop variable takes: for key in ("vms", "shares") / for metric, key in (("a", "b"), ...)."""
    for loop in (n for n in ast.walk(func) if isinstance(n, ast.For) and isinstance(n.iter, ast.Tuple)):
        if isinstance(loop.target, ast.Name) and loop.target.id == name:
            return [e.value for e in loop.iter.elts]
        if isinstance(loop.target, ast.Tuple) and loop.target.elts[0].id == name:
            return [e.elts[0].value for e in loop.iter.elts]
    return []


def _functions():
    for path in CODE:
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                yield path, node


def _calls(func, name):
    return [n for n in ast.walk(func) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == name]


def written_metrics():
    out = set()
    for path, func in _functions():
        if path.name == "db.py" or not _calls(func, "add_metrics"):
            continue
        for t in (n for n in ast.walk(func) if isinstance(n, ast.Tuple) and len(n.elts) == 3 and isinstance(n.ctx, ast.Load)):
            first = t.elts[0]
            if isinstance(t.elts[2], ast.Constant) and isinstance(t.elts[2].value, str):
                continue  # three words, not (name, label, value)
            values = _loop_values(func, first.id) if isinstance(first, ast.Name) else [_pattern(first)]
            out |= {v for v in values if v}
    return out


def written_snapshots():
    out = set()
    for path, func in _functions():
        if path.name == "db.py" or func.name == "snap":
            continue
        module = importlib.import_module(f"lookingglass.{path.stem}") if path.stem != "__main__" else None
        for call in _calls(func, "set_snapshot") + _calls(func, "snap"):
            prefix = "unraid:*:" if call.func.attr == "snap" else ""
            arg = call.args[0]
            values = [_pattern(arg)]
            if isinstance(arg, ast.Name):
                values = [getattr(module, arg.id)] if hasattr(module, arg.id) else _loop_values(func, arg.id)
            assert values and all(values), f"{path}:{call.lineno}: cannot tell which snapshot this writes"
            out |= {prefix + v for v in values}
    return out


def _like(pattern, name):
    return re.fullmatch(".*".join(map(re.escape, pattern.split("*"))), name)


def test_every_stored_metric_is_in_the_catalogue():
    written = written_metrics()
    assert {"cpu_used_pct", "unraid_net_rx_bps", "unifi_device_cpu", "wg_peers_online"} <= written  # it does find them
    missing = [w for w in written if not any(_like(w, m) for m in ai_data.METRICS)]
    assert not missing, f"add to ai_data.METRICS: {missing}"
    gone = [m for m in ai_data.METRICS if not any(_like(w, m) for w in written)]
    assert not gone, f"no longer stored, remove from ai_data.METRICS: {gone}"
    assert all(m in ai.SCHEMA_DOC for m in ai_data.METRICS)


def test_every_snapshot_is_in_the_catalogue():
    written = written_snapshots()
    assert {"vpn", "unraid:*:docker", "unraid:*:vms", "swag:status"} <= written
    known = {re.sub(r"<[^>]+>", "*", k) for k in ai_data.SNAPSHOTS}
    assert not written - known, f"add to ai_data.SNAPSHOTS: {written - known}"
    assert not known - written, f"no longer stored: {known - written}"


def test_every_table_is_described_denied_or_internal():
    tables = set(re.findall(r"CREATE TABLE IF NOT EXISTS (\w+)", Path("lookingglass/schema.sql").read_text()))
    told = {t for t in tables if re.search(rf"\b{t}\(", ai.SCHEMA_DOC)}
    missing = tables - told - ai_sql.DENIED - INTERNAL_TABLES - {"ai_api_connections"}
    assert not missing, f"describe in ai.SCHEMA_DOC (or add to INTERNAL_TABLES / ai_sql.DENIED): {missing}"
    assert not told & (ai_sql.DENIED | INTERNAL_TABLES)


def test_every_offered_tool_exists():
    async def main():
        for name in ai.TOOL_NAMES - {"propose_action"}:
            out = json.loads(await ai.run_tool(name, {"no_such_argument": 1}))
            assert "bad arguments" in out["error"], (name, out)
    asyncio.run(main())


def _slots(values, hours=1.0):
    t = datetime(2026, 12, 1, tzinfo=timezone.utc)
    return [{"t": t + timedelta(hours=i * hours), "avg": v, "min": v - 1, "max": v + 1, "n": 10, "first": v, "last": v} for i, v in enumerate(values)]


def test_summary_of_a_series():
    s = ai_data.summarise(_slots([50 + i for i in range(48)]), False)  # +1 per hour
    assert s["min"] == 49 and s["max"] == 98 and s["first"] == 50 and s["last"] == 97 and s["trend_per_day"] == 24
    assert "trend_per_day" not in ai_data.summarise(_slots([1, 2, 3, 4, 5]), False)  # a few hours: no trend
    # a counter that started again: only what was added
    rows = [{"t": 0, "min": 100, "max": 150}, {"t": 1, "min": 150, "max": 200}, {"t": 2, "min": 0, "max": 30}]
    assert ai_data.summarise(rows, True) == {"increase": 130}


def _container(i, **kw):
    return {"id": f"{i:064x}", "names": [f"/app-{i}"], "image": f"lscr.io/linuxserver/some-image-{i}:latest", "state": "RUNNING",
            "status": "Up 3 days", "autoStart": True, "iconUrl": "x" * 120,
            "ports": [{"ip": "0.0.0.0", "privatePort": 80, "publicPort": 8000 + i, "type": "TCP"}], **kw}


async def _fill(names, containers=5):
    pool = db.pool()
    await pool.execute("TRUNCATE unraid_servers, metrics")
    await pool.execute("DELETE FROM snapshots")
    ids = [await pool.fetchval("INSERT INTO unraid_servers (name, url, api_key) VALUES ($1, 'http://t', 'secret-key') "
                               "RETURNING id", n) for n in names]
    await db.set_snapshot("unraid_status", {str(i): {"name": n, "ok": True, "last": 1766000000, "sections": {
        "shares": {"ok": False, "error": "forbidden"}}} for i, n in zip(ids, names)})
    for i in ids:
        ctrs = [_container(n) for n in range(containers)]
        ctrs[-1].update(state="EXITED", status="Exited (1) 2 hours ago")
        for key, data in {
                "docker": ctrs, "docker_stats": [{"name": "app-1", "cpu_pct": 12.5, "mem_bytes": 1000}],
                "restarts": {"app-2": {"last_hour": 4, "last": 1766000000}}, "held": {"app-3": {"action": "stop", "by": "me"}},
                "ups": [{"name": f"ups-of-{i}"}], "vms": {"domains": [{"name": "HAOS", "state": "RUNNING"}]},
                "metrics": {"cpu": {"percentTotal": 9.5, "cpus": [{"percentTotal": 1}] * 64}, "memory": {"percentTotal": 40}},
                "disks": [{"name": "WDC", "device": "/dev/sda", "smartStatus": "OK", "temperature": 34, "checked": 1766000000}],
                "storage": {"state": "STARTED", "groups": [{"name": "array", "kind": "array", "used_pct": 68, "members": [
                    {"name": "disk1", "status": "DISK_OK", "numErrors": 3, "temp": 35}]}]},
                "notifications": {"overview": {}, "list": [{"title": "Docker", "subject": f"Update {n}", "description": "d" * 200}
                                                           for n in range(40)]}}.items():
            await db.set_snapshot(f"unraid:{i}:{key}", data)
    return ids


@needs_db
def test_unraid_status():
    async def main():
        await db.connect(DSN)
        try:
            a, b = await _fill(["tower", "attic"])
            out = json.loads(await ai.run_tool("unraid_status", {"server": "tower"}))
            srv, = out["servers"]
            assert srv["id"] == a and srv["ups"] == [{"name": f"ups-of-{a}"}] and srv["vms"][0]["name"] == "HAOS"
            assert srv["not_available"] == {"shares": "forbidden"} and srv["smart"][0]["smartStatus"] == "OK"
            assert srv["storage"]["groups"][0]["members"][0]["numErrors"] == 3
            rows = {c["name"]: c for c in srv["containers"]}
            assert rows["app-1"]["cpu_pct"] == 12.5 and rows["app-1"]["published_ports"] == ["8001->80/tcp"]
            assert rows["app-2"]["starts_last_hour"] == 4 and rows["app-3"]["stopped_from_looking_glass"]["by"] == "me"
            assert {c["name"] for c in srv["containers"][:2]} == {"app-2", "app-4"}  # the ones with a problem first
            one = await ai_data.unraid_status(str(b), "app-1")
            assert [c["name"] for c in one["servers"][0]["containers"]] == ["app-1"]
            assert "error" in await ai_data.unraid_status("nope")
            brief = (await ai.tool_system_status())["unraid"]
            assert [(s["id"], s["name"], s["containers_running"]) for s in brief] == [(a, "tower", 4), (b, "attic", 4)]
            # three servers with 80 containers each: shortened, but nothing cut off - every server is there whole
            ids = await _fill(["tower", "attic", "cellar"], containers=80)
            text = await ai.run_tool("unraid_status", {})
            assert "[truncated" not in text and "secret-key" not in text
            out = json.loads(text)
            assert out["left_out_to_fit"]["what"] and [s["ups"][0]["name"] for s in out["servers"]] == [f"ups-of-{i}" for i in ids]
            assert all(s["container_count"] == {"running": 79, "total": 80} for s in out["servers"])
            assert all({"app-2", "app-79"} <= {c["name"] for c in s["containers"]} for s in out["servers"])
        finally:
            await db.pool().execute("TRUNCATE unraid_servers, metrics")
            await db.pool().execute("DELETE FROM snapshots")
            await db.close()
    asyncio.run(main())


@needs_db
def test_metrics_history():
    async def main():
        await db.connect(DSN)
        try:
            a, b = await _fill(["tower", "attic"])
            await db.pool().execute(
                "INSERT INTO metrics (ts, name, labels, value) SELECT now() - make_interval(hours => h), n, l, 90 - h * 0.1 "
                "FROM generate_series(0, 71) h, (VALUES ('unraid_disk_used_pct', $1), ('unraid_disk_used_pct', $2), "
                "('cpu_used_pct', '')) v(n, l)", f"{a}:disk1", f"{b}:disk1")
            await db.pool().execute("INSERT INTO metrics (name, labels, value) SELECT 'container_cpu_pct', $1 || n, n "
                                    "FROM generate_series(1, 60) n", f"{a}:app-")
            run = lambda **kw: ai.run_tool("metrics_history", kw)  # noqa: E731
            out = json.loads(await run(names=["unraid_disk_used_*"], hours=72, server="tower"))
            s, = out["series"]
            assert (s["server"], s["label"], s["last"]) == ("tower", "disk1", 90) and s["points"]
            assert s["first"] == 82.9 and s["trend_per_day"] == pytest.approx(2.4, abs=0.05)
            assert len(json.loads(await run(names="unraid_disk_used_pct, cpu_used_pct", hours=72))["series"]) == 3
            many = json.loads(await run(names=["container_cpu_pct"]))
            assert len(many["series"]) == 40 and many["series"][0]["max"] == 60 and many["left_out"]["series"] == {"container_cpu_pct": 20}
            assert "points" not in many["series"][0]
            assert [x["label"] for x in json.loads(await run(names=["container_cpu_pct"], label="APP-60"))["series"]] == ["app-60"]
            listing = json.loads(await run())
            assert {m["name"] for m in listing["metrics_with_data_in_24_hours"]} == {"unraid_disk_used_pct", "cpu_used_pct", "container_cpu_pct"}
            assert "no such metric" in json.loads(await run(names=["disk_speed"]))["error"]
            assert "no samples" in json.loads(await run(names=["unraid_ups_charge"]))["error"]
            assert "error" in json.loads(await run(names=["cpu_used_pct"], server="tower"))
            assert "error" in json.loads(await run(names=["cpu_used_pct"], hours=float("nan")))
        finally:
            await db.pool().execute("TRUNCATE unraid_servers, metrics")
            await db.pool().execute("DELETE FROM snapshots")
            await db.close()
    asyncio.run(main())


@needs_db
def test_package_search(tmp_path):
    async def main():
        await db.connect(DSN)
        s = Settings(data_dir=str(tmp_path), pkg_enabled=True)
        try:
            await db.pool().execute("TRUNCATE image_packages")
            assert "No package lists" in (await ai.tool_package_search(s, "openssl"))["hint"]
            (tmp_path / "packages").mkdir()
            for key, version in (("k1", "3.0.15"), ("k2", "3.0.15"), ("k3", None)):
                await db.pool().execute("INSERT INTO image_packages (key, image, repo, containers, status) VALUES ($1, $2, 'r', $3, $4)",
                                        key, f"img-{key}:1", [{"name": f"app-{key}"}], "ok" if version else "pending")
                if version:
                    (tmp_path / "packages" / f"{packages.safe_name(key)}.json").write_text(json.dumps({"packages": [
                        {"name": "openssl", "version": version, "type": "apk", "language": "", "locations": []},
                        {"name": "zlib", "version": "1", "type": "apk", "language": "", "locations": ["/usr/lib/openssl.txt"]}]}))
            out = json.loads(await ai.run_tool("package_search", {"search": "openssl 3.0"}, s))
            assert out["packages"] == [{"package": "openssl", "version": "3.0.15", "type": "apk",
                                        "in": {"img-k1:1": ["app-k1"], "img-k2:1": ["app-k2"]}}]  # one entry, not zlib
            assert out["images_without_a_current_list"] == ["img-k3:1"]
            assert list((await ai.tool_package_search(s, "openssl", container="app-k2"))["packages"][0]["in"]) == ["img-k2:1"]
        finally:
            await db.pool().execute("TRUNCATE image_packages")
            await db.close()
    asyncio.run(main())


@needs_db
def test_sql_searches_for_any_text_and_hides_mail_addresses():
    async def main():
        await db.connect(DSN)
        try:
            await db.pool().execute("INSERT INTO notification_rules (name, recipients, last_error) VALUES "
                                    "('ai-test', 'me@example.org', 'refused me@example.org')")
            res = await ai.tool_sql_query("SELECT name FROM notification_rules WHERE name = 'ai-test'")
            if ai_sql.STATE["mode"] != "restricted":
                pytest.skip("the test database user may not create roles")
            assert res["rows"] == [{"name": "ai-test"}]
            for q in ("SELECT * FROM notification_rules", "SELECT recipients FROM notification_rules",
                      "SELECT r::text FROM notification_rules r", "SELECT to_jsonb(r) FROM notification_rules r",
                      "SELECT last_error FROM notification_rules"):
                assert "mail addresses" in (await ai.tool_sql_query(q))["error"], q
            # words of the lists inside a searched text are fine ...
            for text in ("%users%", "a;b", "api_key", "drop table"):
                assert "rows" in await ai.tool_sql_query(f"SELECT count(*) n FROM events WHERE message ILIKE '{text}'"), text
            # ... as names they are not, also when a quote hides them from the list
            for q in ("SELECT * FROM users", "SELECT 1; SELECT 2", "SELECT 1 AS \"a'\", (SELECT count(*) FROM users) AS \"b'\""):
                assert "error" in await ai.tool_sql_query(q), q
            assert "another name" in (await ai.tool_sql_query("SELECT count(*) users FROM alerts"))["error"]
        finally:
            await db.pool().execute("DELETE FROM notification_rules WHERE name = 'ai-test'")
            await db.close()
    asyncio.run(main())
