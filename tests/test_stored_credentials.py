"""Stored credentials: a secret only goes to the server it was entered for, TOTP secrets are encrypted from the start,
and the AI's SQL never runs on the normal database connection."""
import asyncio
import os

import httpx
import pyotp
import pytest
from fastapi import FastAPI, HTTPException
from starlette.middleware.sessions import SessionMiddleware

from lookingglass import ai, ai_models, ai_sql, app_config, auth, crypto, db
from lookingglass.config import Settings

DSN = os.environ.get("TEST_DATABASE_URL")
needs_db = pytest.mark.skipif(not DSN, reason="TEST_DATABASE_URL not set")


def test_same_server():
    same = app_config.same_server
    assert same("https://fw.lan", "https://FW.lan:443/ui/") and same("smtp.example.com", "smtp.example.com")
    for other in ("http://fw.lan", "https://fw.lan:8443", "https://fw.lan@evil.test", "https://fw.lan.evil.test",
                  "https://fw.lan:x", ""):
        assert not same("https://fw.lan", other), other


def test_every_secret_has_a_destination():
    """A new secret setting must say where it is sent to (abuse.ch, AbuseIPDB, GreyNoise: a
    fixed address, no setting; the backup passphrase is sent nowhere)."""
    known = {k for keys in app_config.SECRET_DESTINATIONS.values() for k in keys} | {
        "abusech_auth_key", "abuseipdb_key", "greynoise_key", "backup_auto_passphrase"}
    assert known == app_config.SECRET_KEYS and set(app_config.SECRET_DESTINATIONS) <= set(app_config.BY_KEY)


def test_moving_an_integration_needs_its_secrets_again():
    s = Settings(opnsense_url="https://fw.lan", opnsense_api_key="k", opnsense_api_secret="s", smtp_host="mail.lan",
                 smtp_password="p", pkg_registry_password="r")
    ok = lambda **v: app_config.check_destinations(s, v)  # noqa: E731
    ok(opnsense_url="https://fw.lan/", opnsense_api_key="", opnsense_api_secret="")
    ok(opnsense_url="https://new.lan", opnsense_api_key="k2", opnsense_api_secret="s2")
    ok(opnsense_url="https://new.lan", opnsense_api_key="k2", opnsense_api_secret=None)  # None = removed
    ok(opnsense_url="")           # switched off: nothing is sent
    ok(unifi_url="https://u.lan")  # nothing stored yet
    ok(pkg_registry_host="")      # empty = docker.io, the default
    ok(smtp_port=465)
    for bad in ({"opnsense_url": "https://new.lan", "opnsense_api_key": "k2", "opnsense_api_secret": ""},
                {"opnsense_url": "https://new.lan"}, {"smtp_host": "evil.test", "smtp_password": ""},
                {"pkg_registry_host": "evil.test"}):
        with pytest.raises(app_config.SettingsError, match="enter again"):
            ok(**bad)
    s.opnsense_url = ""  # emptied first, then another address: still not
    with pytest.raises(app_config.SettingsError):
        ok(opnsense_url="https://new.lan")


@needs_db
def test_routes_do_not_send_or_move_a_stored_key(tmp_path, monkeypatch):
    from lookingglass.web.app import create_app
    crypto.init(str(tmp_path))
    sent = []

    async def available(base, key):
        sent.append((base, key))
        return ["m"]

    async def main():
        await db.connect(DSN)
        try:
            pool = db.pool()
            s = Settings(opnsense_url="https://fw.lan", opnsense_api_key="k", opnsense_api_secret="s")
            app = create_app(s, ai.Analyst(s))

            def ep(path, method):
                return next(r.endpoint for r in app.routes if getattr(r, "path", "") == path and method in r.methods)
            c = await ai_models.save_connection(s, {"name": "a", "base_url": "https://real.test/v1", "api_key": "stored"})
            monkeypatch.setattr(ai_models, "available", available)
            for path in ("/api/ai/connections/test", "/api/ai/connections/available"):
                r = await ep(path, "POST")({"id": c.id, "base_url": "https://evil.test/v1"})
                assert not r["ok"] and "enter it again" in r["error"]
            assert not sent
            assert (await ep("/api/ai/connections/test", "POST")({"id": c.id, "base_url": "https://real.test/v2"}))["ok"]
            assert sent == [("https://real.test/v2", "stored")]
            with pytest.raises(ValueError, match="enter it again"):
                await ai_models.save_connection(s, {"name": "a", "base_url": "https://evil.test/v1"}, c.id)
            moved = await ai_models.save_connection(s, {"name": "a", "base_url": "https://new.test", "api_key": "k2"}, c.id)
            assert moved.api_key == "k2"

            u = {"name": "tower", "url": "https://tower.lan", "api_key": "uk"}
            sid = (await ep("/api/unraid/servers", "POST")(u))["id"]
            away = {**u, "id": sid, "url": "https://evil.test", "api_key": ""}
            for call in (ep("/api/unraid/test", "POST")(away), ep("/api/unraid/servers/{sid}", "PUT")(sid, away),
                         ep("/api/settings/test/opnsense", "POST")({"values": {"opnsense_url": "https://evil.test"}})):
                with pytest.raises(HTTPException) as err:
                    await call
                assert err.value.status_code == 400
            assert await pool.fetchval("SELECT url FROM unraid_servers WHERE id = $1", sid) == "https://tower.lan"
            await ep("/api/unraid/servers/{sid}", "PUT")(sid, {**away, "url": "https://tower.lan/x"})
            assert crypto.decrypt(await pool.fetchval("SELECT api_key FROM unraid_servers WHERE id = $1", sid)) == "uk"
        finally:
            await db.pool().execute("DELETE FROM ai_api_connections WHERE name = 'a'")
            await db.pool().execute("DELETE FROM unraid_servers WHERE name = 'tower'")
            await ai_models.load(Settings())
            await db.close()
    asyncio.run(main())


@needs_db
def test_totp_enrolment_stores_the_secret_encrypted(tmp_path, monkeypatch):
    from lookingglass.web import auth_routes
    crypto.init(str(tmp_path))

    async def main():
        await db.connect(DSN)
        try:
            pool = db.pool()
            uid = await pool.fetchval("INSERT INTO users (username, password_hash) VALUES ('totp-test', 'x') RETURNING id")

            async def user(_request):
                return await auth.get_user(uid), False
            monkeypatch.setattr(auth_routes, "current_user", user)
            app = FastAPI()
            auth_routes.register(app, Settings(), None)
            app.add_middleware(SessionMiddleware, secret_key="k")
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as c:
                secret = (await c.post("/api/account/totp/begin")).json()["secret"]
                r = await c.post("/api/account/totp/confirm", json={"code": pyotp.TOTP(secret).now()})
            assert r.status_code == 200
            stored = await pool.fetchval("SELECT totp_secret FROM users WHERE id = $1", uid)
            assert crypto.is_encrypted(stored) and secret not in stored and crypto.decrypt(stored) == secret
        finally:
            await db.pool().execute("DELETE FROM users WHERE username = 'totp-test'")
            await db.close()
    asyncio.run(main())


@needs_db
def test_ai_sql_is_off_without_its_own_login_and_comes_back(monkeypatch):
    async def main():
        await db.connect(DSN)
        real, tries = ai_sql._prepare, []

        async def broken():
            tries.append(1)
            raise OSError("database restarting")
        try:
            monkeypatch.setattr(ai_sql, "_prepare", broken)
            for _ in range(2):  # refused, although the normal connection works - and not tried again each time
                assert "SQL queries are off" in (await ai.tool_sql_query("SELECT 1 AS a"))["error"]
            assert len(tries) == 1 and ai_sql.STATE["mode"] == "unavailable"
            monkeypatch.setattr(ai_sql, "_prepare", real)
            monkeypatch.setattr(ai_sql, "RETRY", 0)
            res = await ai.tool_sql_query("SELECT 1 AS a")
            if ai_sql.STATE["mode"] != "restricted":
                pytest.skip("the test database user may not create roles")
            assert res["rows"] == [{"a": 1}]
            # builds its query from text where the word list does not see it: PostgreSQL refuses it
            assert "error" in await ai.tool_sql_query(
                "SELECT word FROM ts_stat('select to_tsvector(password_ha' || 'sh) from us' || 'ers')")
        finally:
            await db.close()
    asyncio.run(main())
