"""AI additions: usage & cost, automatic triage, proposed actions, plain-language search - and that each of them goes
through privacy mode (ai.py, ai_usage.py, ai_triage.py, ai_actions.py, ai_search.py)."""
import asyncio
import json
import os
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from lookingglass import ai, ai_actions, ai_models, ai_search, ai_subscription, ai_triage, ai_usage, db, privacy
from lookingglass.config import Settings

DSN = os.environ.get("TEST_DATABASE_URL")


def settings(**kw) -> Settings:
    return Settings(ai_base_url="http://ai.test/v1", ai_api_key="k", ai_model="test-model", ai_stream=False, **kw)


# ------------------------------------------------------------------ usage ---
def test_subscription_windows():
    """A Claude subscription: the 5-hour and weekly window instead of a cost."""
    from datetime import UTC, datetime, timedelta
    assert ai_subscription.applies(settings()) and not ai_subscription.applies(settings(ai_price_in="3"))
    assert ai_subscription.applies(settings(ai_price_in="3", ai_sub_usage="on"))
    assert not ai_subscription.applies(settings(ai_sub_usage="off"))
    soon = datetime.now(UTC) + timedelta(hours=2)
    got = ai_subscription.from_headers(httpx.Headers({
        "Anthropic-Ratelimit-Unified-5h-Utilization": "0.4251", "anthropic-ratelimit-unified-5h-reset": str(int(soon.timestamp())),
        "anthropic-ratelimit-unified-7d-utilization": "0.9", "anthropic-ratelimit-unified-7d-reset": "nonsense",
        "anthropic-ratelimit-unified-status": "allowed", "anthropic-ratelimit-unified-7d_sonnet-utilization": "x"}))
    assert [(w["name"], w["pct"]) for w in got] == [("5-hour window", 42.5), ("Week", 90.0)]
    assert got[0]["resets_at"].startswith(soon.strftime("%Y-%m-%dT%H:%M")) and got[1]["resets_at"] is None
    assert ai_subscription.from_headers(httpx.Headers({"content-type": "text/event-stream"})) == []
    # OmniRoute: /v1/me/status accountQuotas, and the dashboard API
    got = ai_subscription.from_self([
        {"provider": "claude", "plan": "max", "quotas": {"session (5h)": {"usedPercentage": 12.04, "resetAt": "2030-01-22T09:00:00Z"},
                                                          "weekly (7d)": {"usedPercentage": 161, "resetAt": 1900000000000},
                                                          "broken": {"usedPercentage": None}}},
        {"provider": "codex", "reason": "not_supported"}, "nonsense"])
    assert [(w["name"], w["pct"]) for w in got] == [("session (5h)", 12.0), ("weekly (7d)", 100.0)]
    assert got[0]["resets_at"] == "2030-01-22T09:00:00+00:00" and got[1]["resets_at"].startswith("2030-03-17")
    two = ai_subscription.from_self([{"provider": "claude", "quotas": {"weekly": {"usedPercentage": 5}}},
                                     {"provider": "claude", "quotas": {"weekly": {"usedPercentage": 6}}}])
    assert [w["name"] for w in two] == ["claude: weekly", "claude #2: weekly"]
    got = ai_subscription.from_dashboard(
        [{"id": "a", "provider": "claude", "name": "My Max"}, {"id": "b", "provider": "x", "isActive": False}, {"id": "c"}],
        {"a": {"quotas": {"session": {"used": 25, "total": 100, "resetAt": None}, "free": {"unlimited": True, "used": 1, "total": 1}},
               "modelQuotas": {"opus weekly": {"used": 1, "total": 4}}}, "b": {"quotas": {"s": {"used": 1, "total": 2}}}})
    assert [(w["name"], w["pct"]) for w in got] == [("session", 25.0), ("opus weekly", 25.0)]
    assert ai_subscription.from_self(None) == [] and ai_subscription.from_dashboard(None, None) == []
    assert ai_subscription.gateway_base(settings()) == "http://ai.test"
    # a window whose reset time has passed is empty again
    old = {"windows": [{"name": "5-hour window", "pct": 99.0, "resets_at": "2020-01-01T00:00:00+00:00"},
                       {"name": "Week", "pct": 50.0, "resets_at": "2999-01-01T00:00:00+00:00"}]}
    cur = ai_subscription.current(old)
    assert cur[0]["pct"] == 0 and cur[0]["reset"] and cur[1]["pct"] == 50.0



def test_usage_numbers():
    s = settings(ai_price_in="3", ai_price_out="15")
    assert ai_usage.cost_of(s, 1_000_000, 100_000) == 4.5
    assert ai_usage.cost_of(settings(), 1_000_000, 1_000_000) == 0
    assert ai_usage.read_usage({"prompt_tokens": 10, "completion_tokens": 4}) == (10, 4)
    assert ai_usage.read_usage({"input_tokens": 7, "output_tokens": 2}) == (7, 2)   # Anthropic-style names
    assert ai_usage.read_usage({}) is None and ai_usage.read_usage(None) is None
    tin, tout = ai_usage.estimate([{"role": "user", "content": "x" * 400}], {"content": "y" * 80})
    assert 100 <= tin <= 120 and tout == 20


# ----------------------------------------------------------------- triage ---
def test_triage_selection():
    s = settings(ai_triage=True, ai_triage_min_severity="high", ai_triage_skip_rules="new_device",
                 ai_triage_rules="", ai_triage_internal_only=False)
    assert ai_triage.wanted(s, {"severity": "critical", "rule": "beaconing"}) == (True, "")
    assert ai_triage.wanted(s, {"severity": "medium", "rule": "beaconing"})[0] is False
    assert ai_triage.wanted(s, {"severity": "high", "rule": "new_device"})[1] == "rule on the skip list"
    s.ai_triage_rules = "attack_chain"
    assert ai_triage.wanted(s, {"severity": "high", "rule": "beaconing"})[1] == "rule not on the list"
    s.ai_triage_rules, s.ai_triage_internal_only = "", True
    assert ai_triage.wanted(s, {"severity": "high", "rule": "x", "src_ip": "192.168.1.5"})[0]
    assert not ai_triage.wanted(s, {"severity": "high", "rule": "x", "src_ip": "203.0.113.5"})[0]
    assert not ai_triage.wanted(s, {"severity": "high", "rule": "x", "src_ip": None})[0]
    # again only when the severity rose since the verdict
    a = {"severity": "critical", "data": {"triage": {"severity": "high", "verdict": "needs attention"}}}
    assert ai_triage.needs_retriage(s, a)
    assert not ai_triage.needs_retriage(s, {**a, "severity": "high"})
    s.ai_triage_retriage = False
    assert not ai_triage.needs_retriage(s, a)


def test_triage_verdict_parsing():
    text = 'I looked at it {"not": "this"}.\n```json\n{"verdict": "Likely Benign", "confidence": "HIGH", ' \
           '"summary": "A backup job.", "why": ["nightly", "same host"], "next": "nothing"}\n```'
    v = ai_triage.parse_verdict(text)
    assert v == {"verdict": "likely benign", "confidence": "high", "summary": "A backup job.",
                 "why": ["nightly", "same host"], "next": ["nothing"]}
    v = ai_triage.parse_verdict('{"verdict": "probably malicious!", "confidence": "sure"}')
    assert v["verdict"] == "likely malicious" and v["confidence"] == "low"
    assert ai_triage.parse_verdict('{"verdict": "unclear"}')["verdict"] == "needs attention"
    with pytest.raises(ValueError):
        ai_triage.parse_verdict("I could not decide.")


def test_triage_mail_hold_and_line():
    now = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)
    fresh = {"severity": "high", "rule": "beaconing", "data": {}, "created_at": now - timedelta(minutes=2)}
    s = settings(ai_triage=True, ai_triage_hold_mail_min=5)
    assert ai_triage.hold_mail(s, fresh, now)
    assert not ai_triage.hold_mail(s, {**fresh, "created_at": now - timedelta(minutes=6)}, now)   # never longer
    assert not ai_triage.hold_mail(s, {**fresh, "data": {"triage": {"error": "x"}}}, now)          # it has an answer
    assert not ai_triage.hold_mail(s, {**fresh, "severity": "low"}, now)                           # not triaged anyway
    assert not ai_triage.hold_mail(settings(ai_triage=True), fresh, now)                           # off by default
    assert not ai_triage.hold_mail(settings(ai_triage=False, ai_triage_hold_mail_min=5), fresh, now)
    a = {"data": {"triage": {"verdict": "likely benign", "confidence": "high", "summary": "A backup."}}}
    assert ai_triage.mail_line(s, a) == "likely benign (high confidence) - A backup."
    assert ai_triage.mail_line(settings(ai_triage_mail=False), a) == "" and ai_triage.mail_line(s, {"data": {}}) == ""


# ---------------------------------------------------------------- actions ---
def test_actions_allowed_and_validation():
    s = settings(block_alias="LG_block", opnsense_url="https://192.168.1.1", opnsense_api_key="k", opnsense_api_secret="s")
    assert set(ai_actions.allowed(s)) == {"block", "snooze", "mute_filter", "close_alert", "change_severity"}
    assert ai_actions.allowed(settings(ai_actions=False)) == [] and ai_actions.tool(settings(ai_actions=False)) is None
    only = settings(ai_actions_allowed="snooze, close alert")
    assert ai_actions.allowed(only) == ["snooze", "close_alert"]
    assert ai_actions.tool(only)["function"]["parameters"]["properties"]["action"]["enum"] == ["snooze", "close_alert"]
    with pytest.raises(ValueError, match="may not be proposed"):
        ai_actions.validate(only, "block", {"ip": "203.0.113.7"})
    p, summary = ai_actions.validate(s, "block", {"ip": "203.0.113.7", "hours": 4})
    assert p == {"ip": "203.0.113.7", "hours": 4.0, "quarantine": False} and summary == "Block 203.0.113.7 for 4 hour(s)"
    with pytest.raises(ValueError, match="OPNsense itself"):
        ai_actions.validate(s, "block", {"ip": "192.168.1.1"})
    with pytest.raises(ValueError, match="quarantine is not set up"):
        ai_actions.validate(s, "block", {"ip": "192.168.1.50", "quarantine": True})
    with pytest.raises(ValueError, match="not set up"):
        ai_actions.validate(settings(), "block", {"ip": "203.0.113.7"})
    p, summary = ai_actions.validate(s, "snooze", {"minutes": 60, "rules": ["port_scan"], "networks": "192.168.1.5"})
    assert p["rules"] == ["port_scan"] and "60 minute" in summary
    with pytest.raises(ValueError, match="silencing everything"):
        ai_actions.validate(s, "snooze", {"minutes": 60})
    with pytest.raises(ValueError, match="unknown rule"):
        ai_actions.validate(s, "snooze", {"minutes": 60, "rules": ["no_such_rule"]})
    f, summary = ai_actions.validate(s, "mute_filter", {"rules": ["port_scan"], "networks": ["192.168.1.5"], "name": "scanner"})
    assert f["action"] == "suppress" and f["rules"] == ["port_scan"] and summary.startswith("Stop alerts")
    again, _ = ai_actions.validate(s, "mute_filter", f)   # what is stored can be checked again when it is approved
    assert again == f
    with pytest.raises(ValueError, match="at least one rule"):
        ai_actions.validate(s, "mute_filter", {"networks": "192.168.1.5"})
    assert ai_actions.validate(s, "close_alert", {"alert_ids": [3, "4"]})[0] == {"alert_ids": [3, 4], "reason": "resolved"}
    with pytest.raises(ValueError):
        ai_actions.validate(s, "change_severity", {"alert_ids": [3], "severity": "urgent"})
    # the tool: a bad proposal goes back to the model as an error, a good one waits for the user
    out = json.loads(asyncio.run(ai_actions.propose(s, {"action": "block", "params": {"ip": "nonsense"}, "reason": "x"})))
    assert "not proposed" in out["error"]
    out = json.loads(asyncio.run(ai_actions.propose(s, {"action": "block", "params": {"ip": "203.0.113.7"}, "reason": "scanner"})))
    assert out["status"] == "pending" and out["proposal"]["reason"] == "scanner"
    msgs = [{"role": "tool", "tool_call_id": "c1", "content": json.dumps(out)}, {"role": "tool", "tool_call_id": "c2", "content": "[]"}]
    assert ai_actions.find(msgs, "c1")[0] == 0 and ai_actions.find(msgs, "c2") is None and ai_actions.find(msgs, "zz") is None


# ----------------------------------------------------------------- search ---
def test_search_fields_are_checked():
    out = ai_search.parse('Sure! {"ip": "192.168.1.50", "hours": 12, "source": "firewall", "action": "block", "port": "443", '
                          '"country": "cn", "evil": "DROP TABLE", "direction": "sideways", "explain": "The TV, last night"}')
    assert out["filters"] == {"hours": 12.0, "port": 443, "ip": "192.168.1.50", "source": "firewall", "action": "block",
                              "country": "CN"}
    assert out["explain"] == "The TV, last night"
    assert ai_search.parse('{"q": "error"}')["filters"] == {"q": "error", "hours": 24.0}
    assert ai_search.clean({"ip": "192.168.1.0/24", "hours": 99999})["filters"] == {"ip": "192.168.1.0/24", "hours": 24.0}
    with pytest.raises(ValueError, match="cannot be searched"):
        ai_search.parse('{"explain": "This cannot be searched for"}')
    with pytest.raises(ValueError):
        ai_search.parse("no json here")


# ------------------------------------------- everything through privacy mode ---
class FakeAI:
    """An OpenAI-compatible endpoint: records what it is sent, answers from a script."""

    def __init__(self, answers):
        self.answers, self.sent = list(answers), []

    def handler(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        self.sent.append(body)
        msg = self.answers.pop(0)
        msg = msg(body) if callable(msg) else msg
        return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", **msg}}],
                                         "usage": {"prompt_tokens": 100, "completion_tokens": 20}})


REAL_CLIENT = httpx.AsyncClient


def patch_http(monkeypatch, fake):
    real = REAL_CLIENT

    def client(*a, **kw):
        kw.pop("transport", None)
        return real(*a, transport=httpx.MockTransport(fake.handler), **kw)
    monkeypatch.setattr(ai.httpx, "AsyncClient", client)


@pytest.mark.skipif(not DSN, reason="TEST_DATABASE_URL not set")
def test_ai_features_use_privacy_mode(monkeypatch):
    async def main():
        await db.connect(DSN)
        try:
            pool = db.pool()
            await pool.execute("TRUNCATE alerts, ai_usage, ai_chats, blocks, ai_pseudonyms, devices")
            await pool.execute("INSERT INTO devices (mac, ip, hostname) VALUES ('aa:bb:cc:dd:ee:01', '192.168.1.50', 'annas-laptop')")
            privacy.invalidate()
            aid = await pool.fetchval(
                "INSERT INTO alerts (rule, severity, title, fingerprint, src_ip, description) VALUES "
                "('beaconing', 'high', 'Beaconing from 192.168.1.50', 't1', '192.168.1.50', 'annas-laptop calls out every 60 s') RETURNING id")

            # ---- plain-language search: general privacy off, forced ON for this feature
            s = settings(ai_privacy=False, ai_nl_privacy="on", ai_price_in="3", ai_price_out="15")
            analyst = ai.Analyst(s)

            def nl_answer(body):
                user = body["messages"][-1]["content"]
                fake_ip = next(line.split(" = ")[1] for line in user.splitlines()[1:] if " = " in line and "192.168.1.50" not in line)
                return {"content": json.dumps({"ip": fake_ip, "hours": 12, "explain": "that device"})}
            fake = FakeAI([nl_answer])
            patch_http(monkeypatch, fake)
            out = await ai_search.ask(analyst, s, "what did annas-laptop do last night")
            sent = json.dumps(fake.sent[0])
            assert "192.168.1.50" not in sent and "annas-laptop" not in sent      # only pseudonyms left the building
            assert "tools" not in fake.sent[0]                                    # it can only fill in fields
            assert out["filters"]["ip"] == "192.168.1.50" and out["private"] is True  # and the answer is translated back
            # the same with privacy off for the feature: the real values are sent
            s.ai_nl_privacy = "off"
            fake = FakeAI([{"content": '{"ip": "192.168.1.50", "explain": "x"}'}])
            patch_http(monkeypatch, fake)
            out = await ai_search.ask(analyst, s, "what did annas-laptop do")
            assert "annas-laptop" in json.dumps(fake.sent[0]) and out["private"] is False
            # ... and without the device list when that is switched off
            s.ai_nl_devices = False
            fake = FakeAI([{"content": '{"q": "x", "explain": "x"}'}])
            patch_http(monkeypatch, fake)
            await ai_search.ask(analyst, s, "errors today")
            assert "192.168.1.50" not in json.dumps(fake.sent[0])

            # ---- triage: follows the general switch (on here)
            s = settings(ai_privacy=True, ai_triage=True, ai_triage_privacy="follow", ai_triage_benign="acknowledge", ai_triage_delay_min=0,
                         ai_price_in="3", ai_price_out="15")
            analyst = ai.Analyst(s)
            verdict = {"verdict": "likely benign", "confidence": "high", "summary": "PLACEHOLDER is a backup client.",
                       "why": ["regular"], "next": []}

            def final(body):
                # the model only knows the pseudonym: it answers with the address it was shown
                tool_result = next(m["content"] for m in body["messages"] if m.get("role") == "tool")
                import re
                fake_ip = re.search(r"\b\d+\.\d+\.\d+\.\d+\b", tool_result).group(0)
                return {"content": json.dumps({**verdict, "summary": f"{fake_ip} is a backup client."})}
            fake = FakeAI([{"content": "", "tool_calls": [{"id": "c1", "type": "function", "function": {
                "name": "alert_detail", "arguments": json.dumps({"alert_id": aid})}}]}, final])
            patch_http(monkeypatch, fake)
            assert (await ai_triage.candidates(s))[0]["id"] == aid
            res = await ai_triage.triage(analyst, s, aid)
            sent = json.dumps(fake.sent)
            assert "192.168.1.50" not in sent and "annas-laptop" not in sent
            assert not any(t["function"]["name"] == "propose_action" for t in fake.sent[0]["tools"])  # triage never acts
            assert res["verdict"] == "likely benign" and res["private"] is True and res["acknowledged"] is True
            assert res["summary"] == "192.168.1.50 is a backup client."            # shown with the real address
            row = await pool.fetchrow("SELECT status, data FROM alerts WHERE id = $1", aid)
            assert row["status"] == "acknowledged" and row["data"]["triage"]["verdict"] == "likely benign"
            assert "triage_running" not in row["data"]
            assert await ai_triage.candidates(s) == []                              # once
            # forced off for triage alone: the real values go out
            await pool.execute("UPDATE alerts SET status = 'open', data = '{}' WHERE id = $1", aid)
            s.ai_triage_privacy = "off"
            fake = FakeAI([{"content": json.dumps(verdict)}])
            patch_http(monkeypatch, fake)
            res = await ai_triage.triage(analyst, s, aid, manual=True)
            assert "192.168.1.50" not in json.dumps(fake.sent[0]["messages"][0])     # (the system prompt has no data)
            assert res["private"] is False and "acknowledged" not in res            # by hand: never acknowledged for you
            # a failure is stored, not retried for ever
            await pool.execute("UPDATE alerts SET status = 'open', data = '{}' WHERE id = $1", aid)
            fake = FakeAI([{"content": "no idea"}])
            patch_http(monkeypatch, fake)
            res = await ai_triage.triage(analyst, s, aid)
            assert "no verdict" in res["error"] and await ai_triage.candidates(s) == []

            # ---- proposed actions in a conversation, privacy mode on
            s = settings(ai_privacy=True, block_alias="LG_block", opnsense_url="https://192.168.1.1", opnsense_api_key="k",
                         opnsense_api_secret="s", quarantine_alias="LG_q")
            analyst = ai.Analyst(s)

            def propose(body):
                user = body["messages"][1]["content"]                       # the question, as the model sees it
                fake_ip = user.split("device ")[1].split(" ")[0]
                assert fake_ip != "192.168.1.50"
                return {"content": "", "tool_calls": [{"id": "p1", "type": "function", "function": {
                    "name": "propose_action", "arguments": json.dumps(
                        {"action": "block", "params": {"ip": fake_ip, "hours": 0, "quarantine": True}, "reason": "beaconing"})}}]}
            fake = FakeAI([propose, {"content": "I proposed to quarantine it."}])
            patch_http(monkeypatch, fake)
            new = await analyst.chat([], "Should device 192.168.1.50 be cut off?")
            assert any(t["function"]["name"] == "propose_action" for t in fake.sent[0]["tools"])
            assert "Approve / Dismiss" in fake.sent[0]["messages"][0]["content"]
            assert "never replaces your answer" in fake.sent[0]["messages"][0]["content"]
            assert "complete answer" in fake.sent[1]["messages"][-1]["content"]   # the card's tool result asks for it
            card = json.loads(next(m["content"] for m in new if m["role"] == "tool"))
            assert card["status"] == "pending" and card["proposal"]["params"]["ip"] == "192.168.1.50"  # the real address
            assert "192.168.1.50" not in json.dumps(fake.sent[1]["messages"][1:])   # the card goes back pseudonymized
            chat_id = await pool.fetchval("INSERT INTO ai_chats (title, messages) VALUES ('t', $1) RETURNING id", new)
            # dismiss: nothing happens, and it cannot be decided twice
            out = await ai_actions.decide(s, chat_id, "p1", False, "me", None)
            assert out["status"] == "dismissed" and await pool.fetchval("SELECT count(*) FROM blocks") == 0
            with pytest.raises(ValueError, match="already dismissed"):
                await ai_actions.decide(s, chat_id, "p1", True, "me", None)
            with pytest.raises(LookupError):
                await ai_actions.decide(s, chat_id, "nope", True, "me", None)
            # approve: runs through the normal blocking code (here: OPNsense is unreachable, the block is stored)
            await pool.execute("UPDATE ai_chats SET messages = $2 WHERE id = $1", chat_id, new)
            from lookingglass import blocking

            class Alias:
                def __init__(self, s, client=None):
                    self.name = ""

                async def add(self, a):
                    pass

                async def close(self):
                    pass
            monkeypatch.setattr(blocking, "Alias", Alias)
            out = await ai_actions.decide(s, chat_id, "p1", True, "me", None)
            assert out["status"] == "approved" and out["result"]["kind"] == "quarantine"
            b = await pool.fetchrow("SELECT host(ip) ip, kind, created_by, reason FROM blocks")
            assert (b["ip"], b["kind"], b["created_by"]) == ("192.168.1.50", "quarantine", "me") and "AI analyst" in b["reason"]
            assert b["reason"].endswith("Reason: beaconing")                           # the analyst's why goes with it
            stored = await pool.fetchval("SELECT messages FROM ai_chats WHERE id = $1", chat_id)
            assert json.loads(next(m["content"] for m in stored if m["role"] == "tool"))["status"] == "approved"
            # alert actions leave a comment with the analyst's reason on every alert they touched
            await pool.execute("UPDATE alerts SET status = 'open', severity = 'high' WHERE id = $1", aid)
            await ai_actions.execute(s, "change_severity", {"alert_ids": [aid], "severity": "low"}, "me", None,
                                     "Known backup job.")
            await ai_actions.execute(s, "close_alert", {"alert_ids": [aid], "reason": "false_positive"}, "me", None,
                                     " Nightly\nbackup to the NAS. ")
            notes = [r["body"] for r in await pool.fetch(
                "SELECT body FROM alert_comments WHERE alert_id = $1 ORDER BY id", aid)][-2:]
            assert notes == ["Severity set to low on a proposal of the AI analyst. Reason: Known backup job.",
                             "Closed as false positive on a proposal of the AI analyst. Reason: Nightly backup to the NAS."]
            # actions switched off: the tool is not offered at all
            s.ai_actions = False
            fake = FakeAI([{"content": "ok"}])
            patch_http(monkeypatch, fake)
            await analyst.chat([], "hello")
            assert not any(t["function"]["name"] == "propose_action" for t in fake.sent[0]["tools"])

            # ---- every request was counted, with what it was for
            kinds = {r["kind"]: r for r in await pool.fetch(
                "SELECT kind, count(*) n, sum(tokens_in) tin, sum(cost) cost, bool_or(estimated) est FROM ai_usage GROUP BY 1")}
            assert set(kinds) == {"search", "triage", "chat"} and kinds["triage"]["n"] == 4 and not kinds["chat"]["est"]
            assert round(kinds["search"]["cost"], 6) == round(3 * (100 * 3 + 20 * 15) / 1e6, 6)   # 3 priced requests
            summ = await ai_usage.summary(settings(ai_price_in="3", ai_price_out="15", ai_budget_month="0.000001"))
            assert summ["over_budget"] and summ["month"]["requests"] == 10
            assert await ai_usage.over_budget(settings(ai_budget_month="0.000001"))
            assert not await ai_usage.over_budget(settings())
            # ---- a subscription: the windows from the answers, the pause percentage, the usage address
            ai_subscription.note(httpx.Headers({"anthropic-ratelimit-unified-5h-utilization": "0.85",
                                                "anthropic-ratelimit-unified-5h-reset": "4102444800",
                                                "anthropic-ratelimit-unified-7d-utilization": "0.2"}),
                                 ai_models.default(settings()))
            ai_subscription._stored_at.clear()
            st = await ai_subscription.state(settings())
            assert st["applies"] and st["source"] == "answers" and not st["paused"]
            assert [(w["name"], w["pct"]) for w in st["windows"]] == [("5-hour window", 85.0), ("Week", 20.0)]
            assert not await ai_usage.over_budget(settings()) and await ai_usage.wait_reason(settings()) == ""
            assert await ai_usage.over_budget(settings(ai_sub_pause_pct="80"))
            assert "5-hour window" in await ai_usage.wait_reason(settings(ai_sub_pause_pct="80"))
            assert not await ai_usage.over_budget(settings(ai_sub_pause_pct="90"))
            assert not await ai_usage.over_budget(settings(ai_sub_pause_pct="80", ai_price_in="3"))   # prices set: cost counts
            assert (await ai_subscription.state(settings(ai_sub_usage="off"))) == {"applies": False, "windows": [], "rate": []}
            seen = []

            def gateway(request):
                seen.append((request.url.path, request.headers.get("authorization")))
                if request.url.path == "/v1/me/status":
                    return httpx.Response(200, json={"accountQuotas": [{"provider": "claude", "quotas": {
                        "session (5h)": {"usedPercentage": 7, "resetAt": "2100-01-01T00:00:00Z"},
                        "weekly (7d)": {"usedPercentage": 33.3, "resetAt": None}}}]})
                return httpx.Response(404)
            real = REAL_CLIENT
            monkeypatch.setattr(ai_subscription.httpx, "AsyncClient",
                                lambda **kw: real(transport=httpx.MockTransport(gateway), **kw))
            st = await ai_subscription.state(settings(), force=True)       # the analyst's own address and key, nothing else
            assert seen == [("/v1/me/status", "Bearer k")] and st["error"] == "" and st["source"] == "gateway"
            assert [(w["name"], w["pct"]) for w in st["windows"]] == [("session (5h)", 7.0), ("weekly (7d)", 33.3)]
            # the key may not read its own usage, but has the manage scope: the dashboard API
            def manage(request):
                if request.url.path == "/v1/me/status":
                    return httpx.Response(403, json={"error": "forbidden"})
                if request.url.path == "/api/providers":
                    return httpx.Response(200, json={"connections": [{"id": "c1", "provider": "claude", "name": "Max"}]})
                return httpx.Response(200, json={"caches": {"c1": {"quotas": {"weekly": {"used": 50, "total": 200}}}}})
            monkeypatch.setattr(ai_subscription.httpx, "AsyncClient",
                                lambda **kw: real(transport=httpx.MockTransport(manage), **kw))
            st = await ai_subscription.state(settings(), force=True)
            assert st["error"] == "" and [(w["name"], w["pct"]) for w in st["windows"]] == [("weekly", 25.0)]
            # refused everywhere: say what to switch on; the last numbers stay
            monkeypatch.setattr(ai_subscription.httpx, "AsyncClient",
                                lambda **kw: real(transport=httpx.MockTransport(lambda r: httpx.Response(403, json={})), **kw))
            st = await ai_subscription.state(settings(), force=True)
            assert "Shared Account Quota" in st["error"] and st["windows"][0]["pct"] == 25.0
            # an address that is no gateway (Anthropic itself, Ollama): nothing to report, no error
            monkeypatch.setattr(ai_subscription.httpx, "AsyncClient",
                                lambda **kw: real(transport=httpx.MockTransport(lambda r: httpx.Response(404, text="not found")), **kw))
            assert (await ai_subscription.state(settings(), force=True))["error"] == ""
            ai_subscription._gateway.clear()
            assert (await ai_triage.tick(ai.Analyst(settings(ai_triage=True, ai_budget_month="0.000001")),
                                         settings(ai_triage=True, ai_budget_month="0.000001"))).startswith("waiting: this month")
            await pool.execute("TRUNCATE alerts, ai_usage, ai_chats, blocks, ai_pseudonyms")
            await pool.execute("DELETE FROM devices WHERE mac = 'aa:bb:cc:dd:ee:01'")
            privacy.invalidate()
        finally:
            await db.close()

    asyncio.run(main())


@pytest.mark.skipif(not DSN, reason="TEST_DATABASE_URL not set")
def test_triage_verdict_survives_new_sightings_and_every_alert_gets_its_turn(monkeypatch):
    """An ongoing alert is updated on every detection run: that must not wipe its verdict. It was triaged again and
    again, and with the newest alert first an older one never got its turn."""
    from lookingglass.detections import raise_alert

    class Analyst:
        asked = []

        def wants_privacy(self, _):
            return False

        async def chat(self, _history, _prompt, *, ref, **_kw):
            self.asked.append(ref)
            await see_all()  # a detection run while the analyst is busy
            row = await db.pool().fetchrow("SELECT data ? 'triage_running' busy FROM alerts WHERE id = $1", ref)
            assert row["busy"]  # still marked as being looked at
            return [{"role": "assistant", "content": '{"verdict": "needs attention", "confidence": "high", "summary": "x"}'}]

    async def see_all(severity="medium"):
        for n in range(3):
            await raise_alert("triage_test", severity, f"ongoing {n}", f"triage_test:{n}")

    async def main():
        await db.connect(DSN)
        try:
            await db.pool().execute("TRUNCATE alerts, ai_usage")
            s = settings(ai_triage=True, ai_triage_min_severity="medium", ai_triage_delay_min=0)
            analyst = Analyst()
            await see_all()
            for _ in range(5):
                await ai_triage.tick(analyst, s)
                await see_all()
            ids = [r["id"] for r in await db.pool().fetch("SELECT id FROM alerts ORDER BY id")]
            assert sorted(analyst.asked) == ids, analyst.asked  # each of them, once
            assert await db.pool().fetchval("SELECT count(*) FROM alerts WHERE data->'triage'->>'verdict' = 'needs attention'") == 3
            # the marker of an automatic quarantine stays too: once per alert
            await db.pool().execute("UPDATE alerts SET data = data || '{\"auto_quarantine\": {\"block\": 1}}'")
            await see_all()
            assert await db.pool().fetchval("SELECT count(*) FROM alerts WHERE data ? 'auto_quarantine'") == 3
            await see_all("high")  # it got worse: a second look
            await ai_triage.tick(analyst, s)
            assert len(analyst.asked) == 4
        finally:
            await db.pool().execute("TRUNCATE alerts, ai_usage")
            await db.close()
    asyncio.run(main())


@pytest.mark.skipif(not DSN, reason="TEST_DATABASE_URL not set")
def test_an_alert_without_a_verdict_says_why():
    from lookingglass.detections import raise_alert

    class Analyst:
        def wants_privacy(self, _):
            return False

        async def chat(self, *_a, **_kw):
            return [{"role": "assistant", "content": '{"verdict": "likely benign", "confidence": "high", "summary": "x"}'}]

    async def main():
        await db.connect(DSN)
        pool = db.pool()

        async def skip(name):
            return (await pool.fetchval("SELECT data->'triage_skip' FROM alerts WHERE title = $1", name)) or {}
        try:
            await pool.execute("TRUNCATE alerts, ai_usage")
            s = settings(ai_triage=True, ai_triage_min_severity="medium", ai_triage_delay_min=0, ai_triage_max_hour=1,
                         ai_triage_skip_rules="skipped_rule")
            for name, sev, rule, kw in (("low", "low", "r", {}), ("rule", "high", "skipped_rule", {}), ("silent", "high", "r", {"silent": True}),
                                        ("a", "medium", "r", {}), ("b", "medium", "r", {})):
                await raise_alert(rule, sev, name, f"why:{name}", **kw)
            await ai_triage.tick(Analyst(), s)  # "b", the newest, has its turn
            assert await skip("b") == {} and "other alerts go first" in (await skip("a"))["why"]
            assert "below medium" in (await skip("low"))["why"] and "Never triage" in (await skip("rule"))["why"]
            assert "silent" in (await skip("silent"))["why"]
            assert not any([(await skip(n))["expected"] for n in ("low", "rule", "silent")])
            await pool.execute("INSERT INTO ai_usage (kind, ref) VALUES ('triage', '1')")
            assert (await ai_triage.tick(Analyst(), s)).startswith("waiting")
            await raise_alert("r", "medium", "a", "why:a")  # seen again: the reason stays
            a = await skip("a")
            assert a["state"] == "waiting" and "limit of 1 triages per hour" in a["why"]
            await pool.execute("UPDATE alerts SET status = 'closed' WHERE title = 'a'")
            for _ in range(2):
                await ai_triage.tick(Analyst(), s)
                a = await skip("a")
                assert a["state"] == "skipped" and a["expected"]
                assert a["why"].startswith("it was closed before the AI got to it. Until then: the limit of 1") and a["why"].count("Until") == 1
            # opened again and its turn: the verdict replaces the reason
            await pool.execute("UPDATE alerts SET status = 'open' WHERE title = 'a'")
            await pool.execute("TRUNCATE ai_usage")
            await ai_triage.tick(Analyst(), s)
            assert await skip("a") == {}
            assert await pool.fetchval("SELECT data->'triage'->>'verdict' FROM alerts WHERE title = 'a'") == "likely benign"
            s.ai_triage_delay_min = 5
            await raise_alert("r", "medium", "fresh", "why:fresh")
            await ai_triage.tick(Analyst(), s)
            assert "wait 5 minute" in (await skip("fresh"))["why"]
        finally:
            await pool.execute("TRUNCATE alerts, ai_usage")
            await db.close()
    asyncio.run(main())
