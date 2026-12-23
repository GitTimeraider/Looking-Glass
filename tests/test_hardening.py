"""The protections of the security review: AI queries as a read-only role, syslog limits, headers, stored secrets."""
import asyncio
import os

import pytest

from lookingglass import ai, ai_sql, auth, crypto, db
from lookingglass.config import Settings
from lookingglass.ingest import MAX_MESSAGE, STATS, SyslogServer
from lookingglass.web.headers import UNTRUSTED_PROXIES, SecurityHeaders

DSN = os.environ.get("TEST_DATABASE_URL")


@pytest.mark.skipif(not DSN, reason="TEST_DATABASE_URL not set")
def test_ai_sql_runs_as_a_role_that_cannot_read_secrets():
    async def main():
        await db.connect(DSN)
        try:
            res = await ai.tool_sql_query("SELECT count(*) FROM events")
            if ai_sql.STATE["mode"] != "restricted":
                pytest.skip("the test database user may not create roles")
            assert "rows" in res
            # the word list refuses these ...
            for q in ("SELECT query_to_xml('select 1', true, true, '')", 'SELECT * FROM U&"\\0075sers"',
                      "SELECT set_config('role', 'x', true)", "SELECT * FROM kv"):
                assert "error" in await ai.tool_sql_query(q)
            # ... and without it the database itself does
            for q in ("SELECT * FROM users", "SELECT value FROM kv", "SELECT * FROM app_settings",
                      "SELECT * FROM ai_pseudonyms", "SELECT pg_read_file('/etc/hostname')",
                      "SELECT query_to_xml('select value from k' || 'v', true, true, '')",
                      "CREATE TABLE lg_x (a int)", "DELETE FROM alerts"):
                with pytest.raises(Exception) as err:
                    await ai_sql.fetch(q)
                assert type(err.value).__name__ in ("InsufficientPrivilegeError", "ReadOnlySQLTransactionError"), q
            assert await ai_sql.fetch("SELECT count(*) FROM alerts")
        finally:
            await db.close()

    asyncio.run(main())


def test_syslog_tcp_refuses_huge_messages_and_unlisted_senders():
    class Writer:
        def __init__(self):
            self.closed = False

        def get_extra_info(self, _):
            return ("192.0.2.9", 5)

        def close(self):
            self.closed = True

    async def run(settings, data):
        server = SyslogServer(settings, None)
        got = []
        server.handle = lambda line, sender: got.append(line)
        reader = asyncio.StreamReader()
        reader.feed_data(data)
        reader.feed_eof()
        w = Writer()
        await server._tcp_client(reader, w)
        return got, w.closed

    ok = b"5 hello" + b"plain line\n"
    assert asyncio.run(run(Settings(), ok)) == (["hello", "plain line\n"], True)
    dropped = STATS.dropped
    got, closed = asyncio.run(run(Settings(), f"{MAX_MESSAGE + 1} ".encode() + b"x" * 100))
    assert got == [] and closed and STATS.dropped == dropped + 1
    got, closed = asyncio.run(run(Settings(syslog_allowed_senders="10.0.0.1"), ok))  # not read at all
    assert got == [] and closed


def test_security_headers_and_untrusted_proxy():
    async def app(scope, receive, send):
        await send({"type": "http.response.start", "status": 200,
                    "headers": [(b"content-security-policy", b"sandbox")] if scope["path"] == "/own" else []})
        await send({"type": "http.response.body", "body": b""})

    async def call(path, headers=()):
        sent = []

        async def send(m):
            sent.append(m)
        await SecurityHeaders(app)({"type": "http", "path": path, "headers": list(headers), "client": ("172.18.0.5", 1)},
                                   None, send)
        return dict(sent[0]["headers"])

    h = asyncio.run(call("/"))
    assert b"frame-ancestors 'none'" in h[b"content-security-policy"] and h[b"x-content-type-options"] == b"nosniff"
    assert b"connect-src 'self'" in h[b"content-security-policy"] and b"http" not in h[b"content-security-policy"]
    assert asyncio.run(call("/own"))[b"content-security-policy"] == b"sandbox"
    UNTRUSTED_PROXIES.clear()
    asyncio.run(call("/", [(b"x-forwarded-for", b"172.18.0.5")]))  # trusted: the web server put the client there
    assert not UNTRUSTED_PROXIES
    asyncio.run(call("/", [(b"x-forwarded-for", b"203.0.113.7")]))
    assert list(UNTRUSTED_PROXIES) == ["172.18.0.5"]
    UNTRUSTED_PROXIES.clear()


def test_totp_secret_is_stored_encrypted(tmp_path):
    import pyotp
    crypto.init(str(tmp_path))
    secret = auth.new_totp_secret()
    stored = crypto.encrypt(secret)
    assert stored.startswith(crypto.PREFIX) and secret not in stored
    assert auth.verify_totp(stored, pyotp.TOTP(secret).now(), 901)
    assert auth.verify_totp(secret, pyotp.TOTP(secret).at(__import__("time").time() - 30), 902)  # from an older version


def test_login_limits_per_account_and_bounded():
    auth._failures.clear()
    key = auth.user_key("  Admin ")
    assert key == "user:admin"
    for _ in range(20):
        auth.record_failure(key)
    assert auth.too_many_failures(key, limit=20) and not auth.too_many_failures(auth.user_key("other"), limit=20)
    for i in range(6000):
        auth.record_failure(f"10.0.{i // 256}.{i % 256}")
    assert len(auth._failures) <= 5001
    auth._failures.clear()
    auth._reset.clear()
    auth.create_reset_code("evil\nWARNING fake line" + "x" * 500)
    assert "\n" not in auth._reset["username"] and len(auth._reset["username"]) <= 100
    auth._reset.clear()


def test_eve_syslog_alert_has_the_key_of_the_api_alert():
    """'Enable eve syslog output' and the API pull deliver the same alert: stored once (same uid); TLS records have none."""
    import json
    from datetime import datetime, timezone

    from lookingglass.parsers.security import ids_from_api, parse_suricata
    eve = {"timestamp": "2026-12-06T10:00:00.123456+0100", "flow_id": 123456789, "event_type": "alert", "src_ip": "10.0.0.5",
           "dest_ip": "1.2.3.4", "proto": "TCP", "alert": {"signature_id": 2019401, "signature": "ET TEST", "severity": 2,
                                                           "action": "allowed"}}
    now = datetime.now(timezone.utc)
    sys_ev = parse_suricata(now, "opnsense", "suricata", json.dumps(eve))
    api_ev = ids_from_api({**eve, "alert": "ET TEST", "alert_sid": 2019401, "alert_action": "allowed", "filepos": 1})
    assert sys_ev["uid"] and sys_ev["uid"] == api_ev["uid"]
    tls = parse_suricata(now, "opnsense", "suricata", json.dumps({"timestamp": eve["timestamp"], "event_type": "tls",
                                                                   "flow_id": 1, "tls": {"sni": "example.org"}}))
    assert not tls.get("uid") and tls["action"] == "tls"


def test_alert_on_tls_connection_keeps_the_client_fingerprints():
    from datetime import datetime, timezone

    from lookingglass.parsers.security import suricata_from_eve
    eve = {"timestamp": "2026-12-06T10:00:00.1+0100", "event_type": "alert", "src_ip": "10.0.0.5", "dest_ip": "1.2.3.4",
           "direction": "to_server", "alert": {"signature_id": 1, "signature": "x", "severity": 2},
           "tls": {"sni": "example.org", "ja3": {"hash": "abc"}, "ja4": "t13d"}}
    now = datetime.now(timezone.utc)
    assert {"ja3": "abc", "ja4": "t13d", "sni": "example.org"}.items() <= suricata_from_eve(eve, now)["data"].items()
    assert "ja3" not in suricata_from_eve({**eve, "direction": "to_client"}, now)["data"]  # the source is the server
