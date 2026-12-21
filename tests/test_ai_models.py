"""Several models for the AI analyst (ai_models.py): the default one for triage / reports / search, extra ones to pick
per conversation - each with its own connection, prices and usage limits (ai_usage.py, ai_subscription.py)."""
import asyncio
import json
import os
from datetime import UTC, datetime, timedelta

import httpx
import pytest

from lookingglass import ai, ai_models, ai_subscription, ai_usage, crypto, db
from lookingglass.config import Settings

DSN = os.environ.get("TEST_DATABASE_URL")


def settings(**kw) -> Settings:
    return Settings(**{"ai_base_url": "http://claude.test/v1", "ai_api_key": "k-claude", "ai_model": "claude-x",
                       "ai_stream": False, **kw})


def lists(monkeypatch, conns, models):
    """Put connections / models in memory as if read from the database."""
    monkeypatch.setattr(ai_models, "_conns", [ai_models.Connection(*c) for c in conns])
    monkeypatch.setattr(ai_models, "_models", [ai_models.ModelRow(*m) for m in models])
    monkeypatch.setattr(ai_models, "_loaded", True)


def test_default_from_settings_before_the_lists():
    """No lists read (tests, the CLI): the default model is the one in the settings, as before."""
    s = settings(ai_price_in="3", ai_price_out="15", ai_name="Claude")
    d = ai_models.default(s)
    assert (d.id, d.name, d.model, d.priced, d.enabled, d.is_default) == ("default", "Claude", "claude-x", True, True, True)
    assert d.cost(1_000_000, 100_000) == 4.5 and ai_usage.cost_of(s, 1_000_000, 100_000) == 4.5
    assert ai_models.default(settings()).name == "claude-x"                      # no name: the model
    assert not ai_models.default(settings(ai_api_key="")).enabled
    assert [p.id for p in ai_models.every(s)] == ["default"] and ai_models.get(s, None) == d


def test_two_lists(monkeypatch):
    s = settings()
    lists(monkeypatch,
          [("1", "Anthropic", "http://claude.test/v1", "k-claude"), ("2", "OpenAI", "https://api.openai.com/v1/", "sk")],
          [("10", "Claude Opus", "1", "claude-x", "0", "0", True), ("11", "GPT", "2", "gpt-5", "1.25", "10", False),
           ("12", "GPT mini", "2", "gpt-5-mini", "0.25", "2", False), ("13", "Claude small", "1", "claude-small", "0", "0", False)])
    ai_models.apply(s)  # the default model into the settings, where triage / reports / search read it
    assert (s.ai_model, s.ai_base_url, s.ai_api_key, s.ai_name) == ("claude-x", "http://claude.test/v1", "k-claude", "Claude Opus")
    d = ai_models.default(s)
    assert (d.id, d.is_default, d.connection_name) == ("10", True, "Anthropic")
    gpt = ai_models.get(s, "11")
    assert (gpt.base_url, gpt.api_key, gpt.price_in, gpt.connection_name, gpt.is_default) == (
        "https://api.openai.com/v1/", "sk", 1.25, "OpenAI", False)
    assert ai_models.get(s, "default") == d and ai_models.get(s, None) == d
    with pytest.raises(LookupError):
        ai_models.get(s, "99")
    assert ai_models.find(s, "99") == d                                           # a removed model: the default one
    pub = ai_models.public(s)
    assert [m["id"] for m in pub] == ["10", "11", "12", "13"] and pub[0]["default"]
    assert pub[0]["conn"] == pub[3]["conn"] != pub[1]["conn"] == pub[2]["conn"]  # one key, several models: shared limits
    assert "k-claude" not in json.dumps(pub) and "k-claude" not in json.dumps([c.public() for c in ai_models.connections()])
    assert [c.public()["models"] for c in ai_models.connections()] == [2, 2]
    # no models at all: the AI is not set up
    lists(monkeypatch, [("1", "Anthropic", "http://claude.test/v1", "k-claude")], [])
    ai_models.apply(s)
    assert not s.ai_enabled


def test_clean_values(monkeypatch):
    lists(monkeypatch, [("1", "OpenAI", "https://api.openai.com/v1/", "sk")], [])
    assert ai_models.clean_connection({"base_url": "https://api.openai.com/v1/", "api_key": " sk "}) == {
        "name": "OpenAI", "base_url": "https://api.openai.com/v1/", "api_key": "sk"}      # the name guessed from the address
    with pytest.raises(ValueError, match="base URL"):
        ai_models.clean_connection({"name": "x", "base_url": "ftp://x"})
    assert ai_models.clean_model({"connection_id": "1", "model": "gpt-5", "price_in": "1,25"}) == {
        "name": "gpt-5", "connection_id": "1", "model": "gpt-5", "price_in": "1,25", "price_out": "0"}
    for bad, msg in [({"connection_id": "1"}, "Model"), ({"connection_id": "9", "model": "m"}, "Connection"),
                     ({"connection_id": "1", "model": "m", "price_out": "-1"}, "negative"),
                     ({"connection_id": "1", "model": "m", "price_in": "abc"}, "number"),
                     ({"connection_id": "1", "model": "m", "name": "x" * 61}, "60")]:
        with pytest.raises(ValueError, match=msg):
            ai_models.clean_model(bad)


def test_limits_from_openai_chatgpt_and_anthropic_headers():
    now = datetime.now(UTC)
    # ChatGPT subscription (Codex): used percent 0-100, the window length in minutes, reset after seconds / at
    got = ai_subscription.from_headers(httpx.Headers({
        "x-codex-primary-used-percent": "37.5", "x-codex-primary-window-minutes": "300",
        "x-codex-primary-reset-after-seconds": "3600",
        "x-codex-secondary-used-percent": "12", "x-codex-secondary-window-minutes": "10080",
        "x-codex-secondary-reset-at": str(int((now + timedelta(days=3)).timestamp()))}))
    assert [(w["name"], w["pct"], w["kind"]) for w in got] == [("5-hour window", 37.5, "quota"), ("Week", 12.0, "quota")]
    assert abs(datetime.fromisoformat(got[0]["resets_at"]) - (now + timedelta(hours=1))) < timedelta(seconds=30)
    assert got[1]["resets_at"].startswith((now + timedelta(days=3)).strftime("%Y-%m-%dT%H"))
    # OpenAI API key: per-minute rate limits (limit / remaining / reset as a duration)
    got = ai_subscription.from_headers(httpx.Headers({
        "x-ratelimit-limit-requests": "500", "x-ratelimit-remaining-requests": "499", "x-ratelimit-reset-requests": "120ms",
        "x-ratelimit-limit-tokens": "30000", "x-ratelimit-remaining-tokens": "22500", "x-ratelimit-reset-tokens": "6m0s"}))
    assert [(w["name"], w["pct"], w["kind"], w["remaining"], w["limit"]) for w in got] == [
        ("Rate limit: requests", 0.2, "rate", 499, 500), ("Rate limit: tokens", 25.0, "rate", 22500, 30000)]
    assert abs(datetime.fromisoformat(got[1]["resets_at"]) - (now + timedelta(minutes=6))) < timedelta(seconds=30)
    # Anthropic API key: the same with RFC 3339 reset times
    got = ai_subscription.from_headers(httpx.Headers({
        "anthropic-ratelimit-requests-limit": "50", "anthropic-ratelimit-requests-remaining": "40",
        "anthropic-ratelimit-requests-reset": "2030-01-01T00:00:00Z",
        "anthropic-ratelimit-input-tokens-limit": "0", "anthropic-ratelimit-input-tokens-remaining": "0"}))
    assert [(w["name"], w["pct"], w["resets_at"]) for w in got] == [("Rate limit: requests", 20.0, "2030-01-01T00:00:00+00:00")]
    assert ai_subscription._after("1h2m3.5s", now) == (now + timedelta(seconds=3723.5)).isoformat()
    assert ai_subscription._after("nonsense") is None and ai_subscription._after("") is None
    # a rate window whose minute is over is full again
    cur = ai_subscription.current({"windows": [{"name": "Rate limit: tokens", "pct": 90, "kind": "rate", "limit": 10,
                                                "remaining": 1, "resets_at": "2020-01-01T00:00:00+00:00"}]})
    assert cur[0]["pct"] == 0 and cur[0]["remaining"] == 10


def test_applies_per_model():
    s = settings(ai_price_in="3")
    sub = ai_models.Profile("2", "ChatGPT Plus", "http://gw.test/v1", "k", "gpt-5")
    api = ai_models.Profile("3", "OpenAI API", "https://api.openai.com/v1", "k", "gpt-5", 1.25, 10)
    assert not ai_subscription.applies(s) and ai_subscription.applies(s, sub) and not ai_subscription.applies(s, api)
    assert ai_subscription.applies(settings(ai_sub_usage="on"), api)
    assert not ai_subscription.applies(settings(ai_sub_usage="off"), sub)


class Endpoint:
    """Two OpenAI-compatible endpoints at once: records which host, key and model every request went to."""

    def __init__(self):
        self.sent, self.bodies = [], []

    def handler(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        self.sent.append((request.url.host, request.headers.get("authorization"), body["model"]))
        self.bodies.append(body)
        headers = {}
        if request.url.host == "openai.test":
            headers = {"x-ratelimit-limit-tokens": "1000", "x-ratelimit-remaining-tokens": "750",
                       "x-ratelimit-reset-tokens": "30s"}
        else:
            headers = {"anthropic-ratelimit-unified-5h-utilization": "0.5", "anthropic-ratelimit-unified-7d-utilization": "0.1"}
        return httpx.Response(200, headers=headers, json={
            "choices": [{"message": {"role": "assistant", "content": f"answer from {body['model']}"}}],
            "usage": {"prompt_tokens": 1000, "completion_tokens": 100}})


@pytest.mark.skipif(not DSN, reason="TEST_DATABASE_URL not set")
def test_models_end_to_end(monkeypatch, tmp_path):
    crypto.init(str(tmp_path))

    async def main():
        await db.connect(DSN)
        try:
            pool = db.pool()
            await pool.execute("TRUNCATE ai_usage, ai_chats, kv")
            s = settings(ai_name="Claude Max")
            await pool.execute("TRUNCATE ai_api_connections CASCADE")
            # an extra model of the first version (table ai_models) and a conversation held with it
            await pool.execute("CREATE TABLE IF NOT EXISTS ai_models (id BIGSERIAL PRIMARY KEY, name TEXT NOT NULL, "
                               "base_url TEXT NOT NULL, api_key TEXT NOT NULL DEFAULT '', model TEXT NOT NULL, "
                               "price_in TEXT NOT NULL DEFAULT '0', price_out TEXT NOT NULL DEFAULT '0')")
            await pool.execute("TRUNCATE ai_models")
            old = await pool.fetchval("INSERT INTO ai_models (name, base_url, api_key, model, price_in) VALUES "
                                      "('Old GPT', 'http://old.test/v1', $1, 'gpt-4o', '2.5') RETURNING id", crypto.encrypt("sk-old"))
            old_chat = await pool.fetchval("INSERT INTO ai_chats (title, model_id) VALUES ('o', $1) RETURNING id", str(old))
            # the first start: the settings of before become the first connection and the default model
            await ai_models.load(s)
            assert [(c.name, c.base_url, c.api_key) for c in ai_models.connections()] == [
                ("claude.test", "http://claude.test/v1", "k-claude"), ("Old GPT", "http://old.test/v1", "sk-old")]
            moved = next(p for p in ai_models.every(s) if p.model == "gpt-4o")
            assert (moved.name, moved.price_in, moved.is_default) == ("Old GPT", 2.5, False)
            assert await pool.fetchval("SELECT model_id FROM ai_chats WHERE id = $1", old_chat) == moved.id
            await ai_models.delete_connection(s, moved.connection)
            await pool.execute("DROP TABLE ai_models")
            d = ai_models.default(s)
            assert (d.name, d.model, d.is_default) == ("Claude Max", "claude-x", True) and d.id != "default"
            claude_conn = ai_models.connections()[0]
            # once only: removing everything later does not bring it back
            await ai_models.load(s)
            assert len(ai_models.connections()) == 1
            # one API key, several models at once
            c = await ai_models.save_connection(s, {"name": "ChatGPT", "base_url": "http://openai.test/v1", "api_key": "sk-gpt"})
            stored = await pool.fetchval("SELECT api_key FROM ai_api_connections WHERE id = $1", int(c.id))
            assert stored != "sk-gpt" and crypto.decrypt(stored) == "sk-gpt"       # the key is stored encrypted
            added = await ai_models.add_models(s, c.id, ["gpt-5", "gpt-5-mini", "gpt-5", " "])
            assert [p.model for p in added] == ["gpt-5", "gpt-5-mini"] and not any(p.is_default for p in added)
            assert await ai_models.add_models(s, c.id, ["gpt-5"]) == []               # already there
            gpt = await ai_models.save_model(s, {"name": "GPT-5", "connection_id": c.id, "model": "gpt-5",
                                                 "price_in": "1.25", "price_out": "10"}, added[0].id)
            # a change of the connection without a key keeps the stored one
            c = await ai_models.save_connection(s, {"name": "ChatGPT", "base_url": "http://openai.test/v1"}, c.id)
            assert c.api_key == "sk-gpt" and ai_models.get(s, gpt.id).api_key == "sk-gpt"
            # more models on the first connection's key
            more = (await ai_models.add_models(s, claude_conn.id, ["claude-small"]))[0]
            assert more.api_key == "k-claude"

            ep = Endpoint()
            real = httpx.AsyncClient

            def client(*a, **kw):
                kw.pop("transport", None)
                return real(*a, transport=httpx.MockTransport(ep.handler), **kw)
            monkeypatch.setattr(ai.httpx, "AsyncClient", client)
            analyst = ai.Analyst(s)
            chat_id = await pool.fetchval("INSERT INTO ai_chats (title) VALUES ('t') RETURNING id")
            new = await analyst.chat([], "hello", ref=chat_id, model=gpt.id)
            assert new[-1]["content"] == "answer from gpt-5"
            new = await analyst.chat([], "hello", ref=chat_id)                       # no model: the default one
            assert new[-1]["content"] == "answer from claude-x"
            assert await analyst.ask("sys", "q", kind="search") == "answer from claude-x"
            assert (await analyst.chat([], "hi", model=more.id))[-1]["content"] == "answer from claude-small"
            assert ep.sent == [("openai.test", "Bearer sk-gpt", "gpt-5"), ("claude.test", "Bearer k-claude", "claude-x"),
                               ("claude.test", "Bearer k-claude", "claude-x"), ("claude.test", "Bearer k-claude", "claude-small")]
            with pytest.raises(LookupError):
                await analyst.chat([], "hello", model="999")


            # every request is counted for its model, with that model's prices
            rows = await pool.fetch("SELECT profile, profile_name, model, cost FROM ai_usage ORDER BY id")
            assert [(r["profile"], r["profile_name"], r["model"]) for r in rows] == [
                (gpt.id, "GPT-5", "gpt-5"), (d.id, "Claude Max", "claude-x"), (d.id, "Claude Max", "claude-x"),
                (more.id, "claude-small", "claude-small")]
            assert rows[0]["cost"] == pytest.approx(1000 / 1e6 * 1.25 + 100 / 1e6 * 10) and rows[1]["cost"] == 0
            summ = await ai_usage.summary(s)
            by = {m["id"]: m for m in summ["models"]}
            assert by[d.id]["month"]["requests"] == 2 and by[gpt.id]["month"]["requests"] == 1 and by[d.id]["default"]
            assert by[added[1].id]["month"]["requests"] == 0
            assert by[d.id]["conn"] == by[more.id]["conn"] != by[gpt.id]["conn"]
            assert by[gpt.id]["priced"] and not by[d.id]["priced"] and summ["prices"]["set"]
            assert {(r["profile"], r["model"]) for r in summ["by_model"]} == {
                (d.id, "claude-x"), (gpt.id, "gpt-5"), (more.id, "claude-small")}

            # the limits of each model come from its own answers: the Claude subscription, the OpenAI rate limit
            ai_subscription._stored_at.clear()
            st_claude = await ai_subscription.state(s)
            st_gpt = await ai_subscription.state(s, ai_models.get(s, gpt.id))
            assert st_claude["applies"] and [(w["name"], w["pct"]) for w in st_claude["windows"]] == [("5-hour window", 50.0), ("Week", 10.0)]
            assert not st_gpt["applies"] and st_gpt["windows"] == []                 # priced: no subscription windows
            assert [(w["name"], w["pct"]) for w in st_gpt["rate"]] == [("Rate limit: tokens", 25.0)]
            assert st_claude["rate"] == []
            # the pause of automatic work follows the default model only
            assert await ai_subscription.over_limit(settings(ai_sub_pause_pct="50"))
            assert not await ai_subscription.over_limit(settings(ai_sub_pause_pct="60"))

            # privacy mode is the same for every model: a model of another connection only sees pseudonyms
            from lookingglass import privacy
            await pool.execute("DELETE FROM devices WHERE mac = 'aa:bb:cc:dd:ee:51'")
            await pool.execute("INSERT INTO devices (mac, ip, hostname) VALUES ('aa:bb:cc:dd:ee:51', '192.168.1.51', 'bobs-laptop')")
            privacy.invalidate()
            ep.bodies.clear()
            await analyst.chat([], "What did bobs-laptop (192.168.1.51) do?", model=gpt.id, private=True)
            sent = json.dumps(ep.bodies)
            assert ep.sent[-1][2] == "gpt-5" and "192.168.1.51" not in sent and "bobs-laptop" not in sent
            ep.bodies.clear()
            await analyst.chat([], "What did bobs-laptop (192.168.1.51) do?", model=gpt.id, private=False)
            assert "bobs-laptop" in json.dumps(ep.bodies)                           # off: the real values
            await pool.execute("DELETE FROM devices WHERE mac = 'aa:bb:cc:dd:ee:51'")
            privacy.invalidate()

            # Make default: triage / reports / search (they read the settings) use it now
            await pool.execute("UPDATE ai_chats SET model_id = NULL WHERE id = $1", chat_id)  # followed the default
            await ai_models.make_default(s, gpt.id)
            assert (s.ai_model, s.ai_base_url, s.ai_api_key, s.ai_name, s.ai_price_in) == ("gpt-5", "http://openai.test/v1", "sk-gpt", "GPT-5", "1.25")
            assert ai_models.default(s).id == gpt.id and not ai_models.get(s, d.id).is_default
            # a conversation that followed the default model keeps the model it was held with
            assert await pool.fetchval("SELECT model_id FROM ai_chats WHERE id = $1", chat_id) == d.id
            # the default model and its connection cannot go while other models are left
            with pytest.raises(ValueError, match="default"):
                await ai_models.delete_model(s, gpt.id)
            with pytest.raises(ValueError, match="default"):
                await ai_models.delete_connection(s, c.id)
            # removing a connection removes its models; their conversations continue with the default one
            assert await ai_models.delete_connection(s, claude_conn.id)
            assert [p.model for p in ai_models.every(s)] == ["gpt-5", "gpt-5-mini"]
            assert await pool.fetchval("SELECT model_id FROM ai_chats WHERE id = $1", chat_id) is None
            await pool.execute("TRUNCATE ai_usage, ai_chats, ai_api_connections CASCADE")
        finally:
            await db.close()

    asyncio.run(main())


def test_available_models(monkeypatch):
    """Load models: the endpoint's model list (OpenAI-compatible), Anthropic's key header as a second try."""
    seen = []

    def handler(request):
        seen.append((request.url.path, request.headers.get("authorization"), request.headers.get("x-api-key")))
        if request.url.host == "anthropic.test" and request.headers.get("authorization"):
            return httpx.Response(401, json={"error": "use x-api-key"})
        if request.url.host == "broken.test":
            return httpx.Response(200, json={"data": []})
        return httpx.Response(200, json={"data": [{"id": "gpt-5"}, {"id": "gpt-5-mini"}, {"id": "gpt-5"}]})
    real = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: real(transport=httpx.MockTransport(handler), **kw))

    async def main():
        assert await ai_models.available("http://openai.test/v1/", "sk") == ["gpt-5", "gpt-5-mini"]
        assert seen[-1] == ("/v1/models", "Bearer sk", None)
        assert await ai_models.available("http://anthropic.test/v1", "ak") == ["gpt-5", "gpt-5-mini"]
        assert seen[-1] == ("/v1/models", None, "ak")
        with pytest.raises(ValueError, match="by hand"):
            await ai_models.available("http://broken.test/v1", "")
        with pytest.raises(ValueError, match="http"):
            await ai_models.available("ftp://x", "")
    asyncio.run(main())
