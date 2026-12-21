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


def test_default_profile_and_lookup(monkeypatch):
    s = settings(ai_price_in="3", ai_price_out="15", ai_name="Claude")
    d = ai_models.default(s)
    assert (d.id, d.name, d.model, d.priced, d.enabled) == ("default", "Claude", "claude-x", True, True)
    assert d.cost(1_000_000, 100_000) == 4.5 and ai_usage.cost_of(s, 1_000_000, 100_000) == 4.5
    assert ai_models.default(settings()).name == "claude-x"                      # no name: the model
    assert not ai_models.default(settings(ai_api_key="")).enabled                # as before: the default needs a key
    gpt = ai_models.Profile("7", "ChatGPT", "https://api.openai.com/v1/", "", "gpt-5", 1.25, 10)
    assert gpt.enabled and gpt.headers() == {}                                    # an extra one may go without a key
    monkeypatch.setattr(ai_models, "_extras", [gpt])
    assert ai_models.get(s, None).is_default and ai_models.get(s, "default").is_default and ai_models.get(s, "7") is gpt
    with pytest.raises(LookupError):
        ai_models.get(s, "8")
    assert ai_models.find(s, "8").is_default                                      # a removed model: the default one
    assert [m["id"] for m in ai_models.public(s)] == ["default", "7"]
    assert "api_key" not in json.dumps(ai_models.public(s)) and ai_models.public(s)[0]["key_set"] is True
    # Make default swaps the entries: the limits belong to the connection, not to the entry
    assert ai_subscription.conn_id(d) != ai_subscription.conn_id(gpt)
    assert ai_subscription.conn_id(d) == ai_subscription.conn_id(ai_models.Profile("9", "x", "HTTP://claude.test/v1/", "k-claude", "y"))


def test_clean_values():
    ok = ai_models.clean({"name": " GPT ", "base_url": "https://api.openai.com/v1/", "model": "gpt-5", "price_in": "1,25"})
    assert ok == {"name": "GPT", "base_url": "https://api.openai.com/v1/", "model": "gpt-5", "api_key": "",
                  "price_in": "1,25", "price_out": "0"}
    for bad, msg in [({"base_url": "http://x", "model": "m"}, "Name"), ({"name": "a", "base_url": "ftp://x", "model": "m"}, "base URL"),
                     ({"name": "a", "base_url": "http://x"}, "Model"),
                     ({"name": "a", "base_url": "http://x", "model": "m", "price_out": "-1"}, "negative"),
                     ({"name": "a", "base_url": "http://x", "model": "m", "price_in": "abc"}, "number")]:
        with pytest.raises(ValueError, match=msg):
            ai_models.clean(bad)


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
        self.sent = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        self.sent.append((request.url.host, request.headers.get("authorization"), body["model"]))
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
            await pool.execute("TRUNCATE ai_usage, ai_chats, ai_models, kv")
            await ai_models.load()
            s = settings(ai_name="Claude Max")
            gpt = await ai_models.save({"name": "ChatGPT", "base_url": "http://openai.test/v1", "api_key": "sk-gpt",
                                        "model": "gpt-5", "price_in": "1.25", "price_out": "10"})
            assert [p.name for p in ai_models.extras()] == ["ChatGPT"]
            stored = await pool.fetchval("SELECT api_key FROM ai_models")
            assert stored != "sk-gpt" and crypto.decrypt(stored) == "sk-gpt"       # the key is stored encrypted
            # a change without a key keeps the stored one
            gpt = await ai_models.save({"name": "ChatGPT", "base_url": "http://openai.test/v1", "model": "gpt-5",
                                        "price_in": "1.25", "price_out": "10"}, gpt.id)
            assert gpt.api_key == "sk-gpt"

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
            assert ep.sent == [("openai.test", "Bearer sk-gpt", "gpt-5"), ("claude.test", "Bearer k-claude", "claude-x"),
                               ("claude.test", "Bearer k-claude", "claude-x")]
            with pytest.raises(LookupError):
                await analyst.chat([], "hello", model="999")

            # every request is counted for its model, with that model's prices
            rows = await pool.fetch("SELECT profile, profile_name, model, cost FROM ai_usage ORDER BY id")
            assert [(r["profile"], r["profile_name"], r["model"]) for r in rows] == [
                (gpt.id, "ChatGPT", "gpt-5"), ("default", "Claude Max", "claude-x"), ("default", "Claude Max", "claude-x")]
            assert rows[0]["cost"] == pytest.approx(1000 / 1e6 * 1.25 + 100 / 1e6 * 10) and rows[1]["cost"] == 0
            summ = await ai_usage.summary(s)
            by = {m["id"]: m for m in summ["models"]}
            assert by["default"]["month"]["requests"] == 2 and by[gpt.id]["month"]["requests"] == 1
            assert by[gpt.id]["priced"] and not by["default"]["priced"] and summ["prices"]["set"]
            assert {(r["profile"], r["model"]) for r in summ["by_model"]} == {("default", "claude-x"), (gpt.id, "gpt-5")}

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

            # Make default: the extra model's connection becomes the settings' one and the other way round
            from lookingglass import app_config
            saved = {}

            async def fake_save(st, changes):
                saved.update(changes)
                for k, v in changes.items():
                    setattr(st, k, v if v is not None else "")
                return list(changes)
            monkeypatch.setattr(app_config, "save", fake_save)
            await pool.execute("UPDATE ai_chats SET model_id = $1 WHERE id = $2", gpt.id, chat_id)
            other = await pool.fetchval("INSERT INTO ai_chats (title) VALUES ('d') RETURNING id")
            await ai_models.make_default(s, gpt.id)
            assert (s.ai_model, s.ai_base_url, s.ai_api_key, s.ai_name, s.ai_price_in) == ("gpt-5", "http://openai.test/v1", "sk-gpt", "ChatGPT", "1.25")
            swapped = ai_models.get(s, gpt.id)
            assert (swapped.name, swapped.model, swapped.api_key, swapped.priced) == ("Claude Max", "claude-x", "k-claude", False)
            # each conversation keeps talking to the same connection
            assert await pool.fetchval("SELECT model_id FROM ai_chats WHERE id = $1", chat_id) is None
            assert await pool.fetchval("SELECT model_id FROM ai_chats WHERE id = $1", other) == gpt.id

            # removing a model: its conversations continue with the default one
            assert await ai_models.delete(gpt.id)
            assert ai_models.extras() == [] and await pool.fetchval("SELECT model_id FROM ai_chats WHERE id = $1", other) is None
            await pool.execute("TRUNCATE ai_usage, ai_chats, ai_models")
        finally:
            await db.close()

    asyncio.run(main())
