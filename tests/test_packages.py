"""Container packages (Unraid › Packages): read with Syft only for new / updated images or when asked, listed and
searchable."""
import asyncio
import os
import stat
import sys
import textwrap

import httpx
import pytest

from lookingglass import app_config, db
from lookingglass.config import Settings
from lookingglass.packages import (
    PackageReader,
    compact,
    parse_image,
)

DSN = os.environ.get("TEST_DATABASE_URL")
needs_db = pytest.mark.skipif(not DSN, reason="TEST_DATABASE_URL not set")

FAKE_SYFT = textwrap.dedent('''\
    #!PYTHON
    import json, os, sys
    args = sys.argv[1:]
    src = args[1]
    with open(os.environ["SYFT_LOG"], "a") as fh:
        fh.write(src + "\\n")
    if "broken" in src:
        sys.stderr.write("[0000] ERROR could not fetch image: UNAUTHORIZED: authentication required\\n"); sys.exit(1)
    out = next(a.split("=", 1)[1] for a in args if a.startswith("syft-json="))
    php = [{"name": "php", "version": "8.3.1", "type": "binary", "language": "", "locations": [{"path": "/usr/local/bin/php"}]},
           {"name": "guzzlehttp/guzzle", "version": "7.8.0", "type": "php-composer", "language": "php",
            "locations": [{"path": "/var/www/composer.lock"}]}] if "nextcloud" in src else []
    json.dump({"distro": {"prettyName": "Debian GNU/Linux 13 (trixie)"}, "source": {"metadata": {"os": "linux", "architecture": "amd64"}},
               "artifacts": php + [{"name": "openssl", "version": "3.5.1-1", "type": "deb", "locations": [{"path": "/var/lib/dpkg/status"}]}]},
              open(out, "w"))
    ''').replace("PYTHON", sys.executable)


def _syft(tmp_path):
    p = tmp_path / "syft"
    p.write_text(FAKE_SYFT)
    p.chmod(p.stat().st_mode | stat.S_IEXEC)
    log = tmp_path / "syft.log"
    log.write_text("")
    return {"pkg_syft_path": str(p), "pkg_tool_env": f"SYFT_LOG={log}", "data_dir": str(tmp_path / "data")}, log


def test_compact_list_and_names():
    doc = {"distro": {"name": "Alpine Linux", "versionID": "3.22"}, "source": {"metadata": {"os": "linux", "architecture": "arm64"}},
           "artifacts": [{"name": "busybox", "version": "1.37", "type": "apk", "locations": [{"path": "/lib/apk/db/installed"}] * 2},
                         {"version": "no name: skipped"}]}
    c = compact(doc)
    assert c == {"distro": "Alpine Linux 3.22", "os": "linux", "arch": "arm64", "packages": [
        {"name": "busybox", "version": "1.37", "type": "apk", "language": "", "locations": ["/lib/apk/db/installed"]}]}
    assert parse_image("nextcloud:30").full == "docker.io/library/nextcloud"
    assert parse_image("lscr.io/linuxserver/jellyfin").tag == "latest"


def test_settings():
    f = app_config.BY_KEY
    assert all(f[k].group == "packages" for k in ("pkg_enabled", "pkg_image_source", "pkg_exclude", "pkg_syft_path"))
    assert all(f[k].group == "vulns" for k in f if k.startswith("vuln_"))  # the Grype matcher has its own tab
    with pytest.raises(app_config.SettingsError, match="NAME=value"):
        app_config._coerce(f["pkg_tool_env"], "just text")
    with pytest.raises(app_config.SettingsError, match="Extra Syft arguments"):
        app_config._coerce(f["pkg_syft_args"], "--x 'unclosed")
    assert Settings().pkg_enabled is False


async def _reset():
    pool = db.pool()
    await pool.execute("TRUNCATE image_packages, unraid_servers")
    await pool.execute("DELETE FROM kv WHERE key LIKE 'packages:%'")
    await pool.execute("DELETE FROM snapshots WHERE key LIKE 'unraid:%'")


@needs_db
def test_read_only_new_or_updated_images_or_when_asked(tmp_path):
    from lookingglass.web.app import create_app

    async def main():
        await db.connect(DSN)
        try:
            await _reset()
            pool = db.pool()
            tools, log = _syft(tmp_path)
            reads = lambda: [x for x in log.read_text().splitlines() if x]
            sid = await pool.fetchval("INSERT INTO unraid_servers (name, url, api_key) VALUES ('Tower', 'http://t', 'k') RETURNING id")
            ctrs = [{"names": ["/nextcloud"], "image": "nextcloud:30", "state": "RUNNING", "created": 100},
                    {"names": ["/db"], "image": "postgres:18", "state": "RUNNING", "created": 100},
                    {"names": ["/skip"], "image": "test/thing:1", "state": "RUNNING", "created": 100}]
            await db.set_snapshot(f"unraid:{sid}:docker", ctrs)
            s = Settings(pkg_enabled=True, pkg_exclude="test/*", **tools)
            r = PackageReader(s)
            await r.tick()  # first time: every image (they are new)
            assert sorted(reads()) == ["registry:docker.io/library/nextcloud:30", "registry:docker.io/library/postgres:18"]
            rows = {x["image"]: x for x in await pool.fetch("SELECT * FROM image_packages")}
            assert set(rows) == {"nextcloud:30", "postgres:18"}  # excluded one left out
            assert rows["nextcloud:30"]["status"] == "ok" and rows["nextcloud:30"]["packages"] == 3
            assert rows["nextcloud:30"]["distro"] == "Debian GNU/Linux 13 (trixie)"
            await r.tick()  # nothing changed: nothing read
            assert len(reads()) == 2
            # nextcloud updated (Unraid recreates the container, digest unknown): only that image is read again
            ctrs[0] = {**ctrs[0], "created": 200}
            await db.set_snapshot(f"unraid:{sid}:docker", ctrs)
            await r.tick()
            assert reads()[2:] == ["registry:docker.io/library/nextcloud:30"]
            # asked for one image / for all
            ep = {x.path: x.endpoint for x in create_app(s, None).routes if getattr(x, "path", "").startswith("/api/packages")}
            await ep["/api/packages/update"]({"image": rows["postgres:18"]["key"]})
            await r.tick()
            assert reads()[3:] == ["registry:docker.io/library/postgres:18"]
            await ep["/api/packages/update"]({})
            await r.tick()
            assert sorted(reads()[4:]) == ["registry:docker.io/library/nextcloud:30", "registry:docker.io/library/postgres:18"]
            # a container removed: its image goes; a failing image is shown with its error
            await db.set_snapshot(f"unraid:{sid}:docker", [ctrs[0], {"names": ["/b"], "image": "broken/x:1", "created": 1}])
            await r.tick()
            rows = {x["image"]: x for x in await pool.fetch("SELECT * FROM image_packages")}
            assert set(rows) == {"nextcloud:30", "broken/x:1"} and "UNAUTHORIZED" in rows["broken/x:1"]["error"]
            # the page
            imgs = await ep["/api/packages/images"]()
            assert imgs["enabled"] and imgs["status"]["last_run"] and len(imgs["images"]) == 2
            call = lambda **kw: ep["/api/packages"](**{"q": None, "type": None, "language": None, "image": None, "limit": 1000, **kw})
            php = await call(q="php")
            assert {x["name"] for x in php["rows"]} == {"php", "guzzlehttp/guzzle"} and php["rows"][0]["containers"] == ["nextcloud"]
            assert (await call(type="php-composer"))["total"] == 1 and (await call(language="php"))["total"] == 1
            assert (await call(q="openssl nextcloud"))["total"] == 1  # every word
            assert (await call(q="php", limit=1))["total"] == 2 and len((await call(q="php", limit=1))["rows"]) == 1
            # switched off: nothing is read, and Update says why
            s.pkg_enabled = False
            with pytest.raises(Exception, match="Switch it on"):
                await ep["/api/packages/update"]({})
        finally:
            await db.close()

    asyncio.run(main())


async def _server(name="Tower", docker_url=None):
    return await db.pool().fetchval("INSERT INTO unraid_servers (name, url, api_key, docker_url) VALUES ($1, 'http://t', 'k', $2) "
                                    "RETURNING id", name, docker_url)


def _ctr(name, image, created):
    return {"names": [f"/{name}"], "image": image, "state": "RUNNING", "created": created}


def _with_db(tmp_path, body):
    async def main():
        await db.connect(DSN)
        try:
            await _reset()
            tools, log = _syft(tmp_path)
            await body(Settings(pkg_enabled=True, **tools), lambda: log.read_text().split())
        finally:
            await _reset()
            await db.close()

    asyncio.run(main())


@needs_db
def test_update_interrupted_by_a_restart_is_finished_afterwards(tmp_path):
    """Looking Glass itself is often updated together with the other containers: stopped in the middle of reading."""
    async def body(s, reads):
        sid = await _server()
        await db.set_snapshot(f"unraid:{sid}:docker", [_ctr("a", "x/a:1", 1), _ctr("b", "x/b:1", 1)])
        await PackageReader(s).tick()
        await db.pool().execute("UPDATE image_packages SET read_at = now() - interval '3 days'")
        await db.set_snapshot(f"unraid:{sid}:docker", [_ctr("a", "x/a:1", 2), _ctr("b", "x/b:1", 2)])
        r = PackageReader(s)
        r.status = await db.kv_get("packages:status")

        async def killed(t):
            raise asyncio.CancelledError
        r.read = killed
        with pytest.raises(asyncio.CancelledError):
            await r.tick()
        r = PackageReader(s)  # started again
        r.status = await db.kv_get("packages:status")
        await r.tick()
        assert await db.pool().fetchval("SELECT count(*) FROM image_packages WHERE read_at > now() - interval '1 hour'") == 2
        n = len(reads())
        await r.tick()
        assert len(reads()) == n  # done: not again

    _with_db(tmp_path, body)


@needs_db
def test_one_unexpected_error_does_not_stop_the_other_images(tmp_path):
    async def body(s, reads):
        sid = await _server()
        await db.set_snapshot(f"unraid:{sid}:docker", [_ctr("a", "x/a:1", 1), _ctr("b", "x/b:1", 1)])
        r = PackageReader(s)
        real = r.read

        async def read(t):
            if t.image == "x/a:1":
                raise RuntimeError("odd")
            return await real(t)
        r.read = read
        await r.tick()
        rows = {x["image"]: x for x in await db.pool().fetch("SELECT * FROM image_packages")}
        assert rows["x/a:1"]["status"] == "error" and "odd" in rows["x/a:1"]["error"]
        assert rows["x/b:1"]["status"] == "ok"

    _with_db(tmp_path, body)


@needs_db
def test_old_image_goes_although_another_server_is_not_listed(tmp_path):
    async def body(s, reads):
        sid = await _server()
        await _server("Offline")  # never answered: no container list
        await db.set_snapshot(f"unraid:{sid}:docker", [_ctr("a", "x/a:1", 1)])
        await db.pool().execute("INSERT INTO image_packages (key, image, repo, containers) VALUES ('k', 'y:1', 'y', $1)",
                                [{"server": "Offline", "name": "y"}])
        r = PackageReader(s)
        await r.tick()
        await db.set_snapshot(f"unraid:{sid}:docker", [_ctr("a", "x/a:2", 2)])
        await r.tick()
        assert {x["image"] for x in await db.pool().fetch("SELECT image FROM image_packages")} == {"x/a:2", "y:1"}

    _with_db(tmp_path, body)


@needs_db
def test_new_image_seen_in_the_docker_api_when_the_container_list_is_old(tmp_path, monkeypatch):
    state = {"id": "sha256:1", "digest": "sha256:aaa", "created": 1, "down": False, "gone": False}

    def answer(req):
        if state["down"]:
            return httpx.Response(503)
        if req.url.path == "/containers/json":
            if state["gone"]:
                return httpx.Response(200, json=[{"Names": ["/other"], "Image": "x/o:1", "ImageID": "sha256:9", "Created": 1}])
            return httpx.Response(200, json=[{"Names": ["/a"], "Image": "x/a:1", "ImageID": state["id"], "Created": state["created"]}])
        return httpx.Response(200, json={"RepoDigests": [f"x/a@{state['digest']}"]})

    real = httpx.AsyncClient
    monkeypatch.setattr("lookingglass.packages.httpx.AsyncClient",
                        lambda **kw: real(**kw, transport=httpx.MockTransport(answer)))

    async def body(s, reads):
        sid = await _server(docker_url="http://proxy:2375")
        await db.set_snapshot(f"unraid:{sid}:docker", [_ctr("a", "x/a:1", 1)])
        r = PackageReader(s)
        await r.tick()
        await r.tick()
        assert reads() == ["registry:docker.io/x/a@sha256:aaa"]
        state.update(id="sha256:2", digest="sha256:bbb", created=2)  # updated; the Unraid API still lists the old one
        await r.tick()
        assert reads()[1:] == ["registry:docker.io/x/a@sha256:bbb"]
        assert await db.pool().fetchval("SELECT array_agg(digest) FROM image_packages") == ["sha256:bbb"]
        state["down"] = True  # the Docker API away for a moment is no change
        await r.tick()
        state["down"] = False
        await r.tick()
        assert len(reads()) == 2
        state["gone"] = True  # looked at in the middle of an update, the container does not exist: its image is kept
        await r.tick()
        assert await db.pool().fetchval("SELECT array_agg(digest) FROM image_packages") == ["sha256:bbb"]
        state["gone"] = False
        # recreated with the same image: nothing to read, but the row says it was checked
        await db.pool().execute("UPDATE image_packages SET seen_at = now() - interval '1 day'")
        state["created"] = 3
        await r.tick()
        assert len(reads()) == 2
        assert await db.pool().fetchval("SELECT seen_at > now() - interval '1 minute' FROM image_packages")

    _with_db(tmp_path, body)
