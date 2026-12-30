"""Automatic first look at new alerts by the AI analyst (Settings › AI analyst › "Let the AI look at new alerts").

For every new open alert that passes the settings (severity, rule lists, only-internal) the analyst investigates with
its normal read-only tools and writes a verdict: *likely benign*, *needs attention* or *likely malicious*, with a
confidence, a one-paragraph summary, the reasons and what to do next. The verdict is stored with the alert
(``alerts.data.triage``), shown on the Alerts page and added to notification mails.

It never closes, mutes or blocks anything. The only thing it may do by itself - and only when you choose so - is set
a *likely benign* alert to acknowledged.

Cost control: a wait before triage, at most N per hour and per day, a limit on tool rounds, and the monthly budget of
Settings › AI analyst. Privacy: "Triage: privacy mode" - follow the general privacy mode, or force it on / off for
triage alone.
"""
from __future__ import annotations

import asyncio
import json
import logging
import re
from datetime import datetime, timezone
from typing import Any

from . import ai_usage, db
from .config import Settings
from .parsers.common import is_internal_ip, parse_networks

log = logging.getLogger(__name__)

SEVERITIES = ["info", "low", "medium", "high", "critical"]
VERDICTS = ("likely benign", "needs attention", "likely malicious")
CONFIDENCE = ("low", "medium", "high")

PROMPT = """Triage alert #{id} of Looking Glass. Investigate it with your tools (alert_detail first, then whatever
you need: the events behind it, the device or address, related alerts, earlier comments on similar alerts) and decide
how worried the owner of this home / small network should be.

Finish with ONE JSON object and nothing after it:
{{"verdict": "likely benign" | "needs attention" | "likely malicious",
  "confidence": "low" | "medium" | "high",
  "summary": "two or three sentences in plain language: what happened and what you conclude",
  "why": ["the facts your verdict rests on, most important first (max 5)"],
  "next": ["what the owner should do or check, concrete (max 4; empty when nothing)"]}}

Rules: base the verdict on what the tools show, not on the alert title alone. When the data is not enough to tell, say
"needs attention" with low confidence instead of guessing. Do not propose that Looking Glass be reconfigured unless
the alert is clearly a recurring false alarm.{extra}"""


def _list(value: Any) -> list[str]:
    return [p.strip() for p in re.split(r"[,;\n]+", str(value or "")) if p.strip()]


def wanted(s: Settings, alert: dict[str, Any]) -> tuple[bool, str]:
    """Whether the settings want this alert triaged, and when not: why."""
    sev = alert.get("severity")
    floor = s.ai_triage_min_severity if s.ai_triage_min_severity in SEVERITIES else "high"
    if sev not in SEVERITIES or SEVERITIES.index(sev) < SEVERITIES.index(floor):
        return False, f"below {floor}"
    only, skip = _list(s.ai_triage_rules), _list(s.ai_triage_skip_rules)
    if only and alert.get("rule") not in only:
        return False, "rule not on the list"
    if alert.get("rule") in skip:
        return False, "rule on the skip list"
    if s.ai_triage_internal_only:
        ip = alert.get("src_ip")
        if not ip or not is_internal_ip(str(ip), parse_networks(s.internal_networks)):
            return False, "not one of your own devices"
    return True, ""


def needs_retriage(s: Settings, alert: dict[str, Any]) -> bool:
    """An alert that was triaged at a lower severity than it has now (when Settings asks for that)."""
    tri = (alert.get("data") or {}).get("triage") or {}
    if not tri or not s.ai_triage_retriage:
        return False
    was, now = tri.get("severity"), alert.get("severity")
    return was in SEVERITIES and now in SEVERITIES and SEVERITIES.index(now) > SEVERITIES.index(was)


def hold_mail(s: Settings, alert: dict[str, Any], now: datetime | None = None) -> bool:
    """Whether a notification mail about this alert should wait a little for the verdict (Settings › AI analyst ›
    "Hold notification mails for the verdict"): only alerts that will be triaged, have no verdict yet and are younger
    than the hold time - a mail is never held longer than that."""
    hold = int(getattr(s, "ai_triage_hold_mail_min", 0) or 0)
    if hold <= 0 or not (s.ai_triage and s.ai_enabled):
        return False
    if (alert.get("data") or {}).get("triage") or not wanted(s, alert)[0]:
        return False
    born = alert.get("created_at")
    if not isinstance(born, datetime):
        return False
    return ((now or datetime.now(timezone.utc)) - born).total_seconds() < hold * 60


def mail_line(s: Settings, alert: dict[str, Any]) -> str:
    """'AI triage: likely benign (high confidence) - summary' for a notification mail; '' when there is none."""
    tri = (alert.get("data") or {}).get("triage") or {}
    if not tri.get("verdict") or not getattr(s, "ai_triage_mail", True):
        return ""
    return f"{tri['verdict']} ({tri.get('confidence') or '?'} confidence) - {tri.get('summary') or ''}".strip(" -")


def parse_verdict(text: str) -> dict[str, Any]:
    """The JSON object at the end of the analyst's answer -> a clean verdict; ValueError when there is none."""
    doc = None
    for m in reversed(list(re.finditer(r"\{", text or ""))):
        chunk = text[m.start():]
        end = chunk.rfind("}")
        if end < 0:
            continue
        try:
            cand = json.loads(chunk[: end + 1])
        except ValueError:
            continue
        if isinstance(cand, dict) and "verdict" in cand:
            doc = cand
            break
    if doc is None:
        raise ValueError("the analyst gave no verdict in the expected form")
    verdict = str(doc.get("verdict") or "").strip().lower()
    if verdict not in VERDICTS:
        verdict = next((v for v in VERDICTS if v.split()[-1] in verdict), "needs attention")
    conf = str(doc.get("confidence") or "").strip().lower()

    def items(key: str, n: int) -> list[str]:
        v = doc.get(key)
        v = [v] if isinstance(v, str) else v if isinstance(v, list) else []
        return [str(x).strip()[:400] for x in v if str(x).strip()][:n]
    return {"verdict": verdict, "confidence": conf if conf in CONFIDENCE else "low",
            "summary": str(doc.get("summary") or "").strip()[:1200], "why": items("why", 5), "next": items("next", 4)}


async def triage(analyst: Any, s: Settings, alert_id: int, manual: bool = False) -> dict[str, Any]:
    """Investigate one alert and store the verdict with it. Returns what was stored (``error`` when it failed)."""
    pool = db.pool()
    row = await pool.fetchrow("SELECT id, severity, status FROM alerts WHERE id = $1", alert_id)
    if not row:
        raise LookupError("This alert does not exist (any more).")
    private = analyst.wants_privacy("ai_triage_privacy")
    extra = f"\n\nNotes from the owner:\n{s.ai_triage_instructions.strip()}" if str(s.ai_triage_instructions or "").strip() else ""
    out: dict[str, Any] = {"at": datetime.now(timezone.utc).isoformat(), "severity": row["severity"], "model": s.ai_model,
                           "private": private, "manual": manual}
    await pool.execute("UPDATE alerts SET data = jsonb_set(coalesce(data, '{}'::jsonb), '{triage_running}', 'true') WHERE id = $1", alert_id)
    try:
        msgs = await analyst.chat([], PROMPT.format(id=alert_id, extra=extra), kind="triage", ref=alert_id,
                                  max_rounds=int(s.ai_triage_tool_rounds), private=private, actions=False)
        out.update(parse_verdict(msgs[-1].get("content") or ""))
        out["steps"] = sum(1 for m in msgs if m.get("role") == "tool")
    except Exception as exc:  # noqa: BLE001 - stored with the alert; "Triage again" on the Alerts page
        log.warning("AI triage of alert #%s failed: %s", alert_id, exc)
        out["error"] = str(exc)[:500]
    await pool.execute(
        "UPDATE alerts SET data = (coalesce(data, '{}'::jsonb) - 'triage_running' - 'triage_skip') || jsonb_build_object('triage', $2::jsonb) "
        "WHERE id = $1", alert_id, out)
    if out.get("verdict") == "likely benign" and s.ai_triage_benign == "acknowledge" and not manual:
        n = await pool.execute("UPDATE alerts SET status = 'acknowledged' WHERE id = $1 AND status = 'open'", alert_id)
        if not n.endswith(" 0"):
            await pool.execute("INSERT INTO alert_comments (alert_id, author, body) VALUES ($1, 'AI analyst', $2)", alert_id,
                               "Acknowledged automatically: the AI triage found it likely benign (Settings › AI analyst).")
            out["acknowledged"] = True
    if out.get("verdict"):
        log.info("AI triage of alert #%s: %s (%s confidence)", alert_id, out["verdict"], out["confidence"])
    return out


async def recent_counts() -> tuple[int, int]:
    """Automatic triages in the last hour and the last 24 hours (from the usage log)."""
    r = await db.pool().fetchrow(
        "SELECT count(DISTINCT ref) FILTER (WHERE ts > now() - interval '1 hour') h, count(DISTINCT ref) d "
        "FROM ai_usage WHERE kind = 'triage' AND ts > now() - interval '24 hours'")
    return int(r["h"] or 0), int(r["d"] or 0)


async def candidates(s: Settings, limit: int = 20) -> list[dict[str, Any]]:
    """Open alerts that are old enough, not triaged yet (or risen since), newest severity first."""
    rows = await db.pool().fetch(
        "SELECT id, rule, severity, host(src_ip) src_ip, data, created_at FROM alerts WHERE status = 'open' "
        "AND created_at < now() - make_interval(mins => $1) AND last_seen > now() - interval '24 hours' "
        "AND NOT coalesce(data ? 'triage_running', false) "
        "ORDER BY array_position(ARRAY['critical','high','medium','low','info'], severity), id DESC LIMIT 300",
        max(0, int(s.ai_triage_delay_min)))
    out = []
    for r in rows:
        a = dict(r)
        a["data"] = a["data"] if isinstance(a["data"], dict) else {}
        if not wanted(s, a)[0]:
            continue
        if a["data"].get("triage") and not needs_retriage(s, a):
            continue
        out.append(a)
        if len(out) >= limit:
            break
    return out


def skip_reason(s: Settings, a: dict[str, Any], wait: str = "") -> dict[str, Any]:
    """Why an alert has no verdict, for the Alerts page: {why, state: waiting | skipped, expected}. ``expected``: the
    settings do want it triaged, so its absence is worth a label in the list. ``wait``: what holds all triage up."""
    data, status = a.get("data") or {}, a.get("status")
    yes, reason = wanted(s, a)
    if not yes:
        why = {"rule not on the list": "its rule is not in Settings › AI analyst › Triage only these rules",
               "rule on the skip list": "its rule is in Settings › AI analyst › Never triage these rules",
               "not one of your own devices": "its source is not one of your own devices (Settings › AI analyst › Triage only "
                                              "alerts about your own devices)",
               }.get(reason, f"its severity is {reason} (Settings › AI analyst › Triage alerts from severity)")
        return {"why": why, "state": "skipped", "expected": False}
    if status == "open":
        if not wait and a.get("young"):
            wait = f"new alerts wait {int(s.ai_triage_delay_min)} minute(s) first (Settings › AI analyst › Wait before triage)"
        return {"why": wait or "other alerts go first (one at a time, the highest severity and the newest first)",
                "state": "waiting", "expected": True}
    created_closed = None
    if data.get("snoozed"):
        created_closed = "it was snoozed: only open alerts are triaged"
    elif a.get("close_reason") == "known_false_positive":
        created_closed = "it repeats an alert you closed as false positive: only open alerts are triaged"
    elif a.get("close_reason") == "muted":
        created_closed = "this kind of alert is silent for the device: only open alerts are triaged"
    elif data.get("filter"):
        created_closed = "an alert filter closed it: only open alerts are triaged"
    if created_closed:
        return {"why": created_closed, "state": "skipped", "expected": False}
    how = "it closed by itself" if data.get("auto_closed") else f"it was {status}"
    before = data.get("triage_skip") or {}
    held = f". Until then: {before['why']}" if before.get("state") == "waiting" and before.get("why") else ""
    return {"why": f"{how} before the AI got to it{held}", "state": "skipped", "expected": True}


async def explain(s: Settings, wait: str = "", busy: int | None = None) -> None:
    """Write down with every recent alert without a verdict why it has none (alerts.data.triage_skip). An alert that
    is not open any more keeps the reason it got then. ``busy``: the alert that is triaged right now."""
    rows = await db.pool().fetch(
        "SELECT id, rule, severity, status, close_reason, host(src_ip) src_ip, data, "
        "created_at >= now() - make_interval(mins => $1) young FROM alerts "
        "WHERE last_seen > now() - interval '24 hours' AND NOT coalesce(data ?| ARRAY['triage', 'triage_running'], false) "
        "AND (status = 'open' OR coalesce(data->'triage_skip'->>'state', '') <> 'skipped') AND id IS DISTINCT FROM $2 "
        "ORDER BY id DESC LIMIT 1000", max(0, int(s.ai_triage_delay_min)), busy)
    for r in rows:
        a = dict(r)
        a["data"] = a["data"] if isinstance(a["data"], dict) else {}
        new, old = skip_reason(s, a, wait), a["data"].get("triage_skip") or {}
        if any(new[k] != old.get(k) for k in new):
            await db.pool().execute(
                # not when it changed meanwhile: closed / opened, or a triage started by hand
                "UPDATE alerts SET data = coalesce(data, '{}'::jsonb) || jsonb_build_object('triage_skip', $2::jsonb) "
                "WHERE id = $1 AND status = $3 AND NOT coalesce(data ?| ARRAY['triage', 'triage_running'], false)",
                a["id"], {**new, "at": datetime.now(timezone.utc).isoformat()}, a["status"])


async def state(s: Settings) -> dict[str, Any]:
    hour, day = await recent_counts()
    return {"enabled": bool(s.ai_triage and s.ai_enabled), "hour": hour, "day": day, "max_hour": s.ai_triage_max_hour,
            "max_day": s.ai_triage_max_day, "over_budget": await ai_usage.over_budget(s),
            "privacy": str(s.ai_triage_privacy), "last": await db.kv_get("ai_triage:state", {}) or {}}


async def tick(analyst: Any, s: Settings) -> str:
    """One round of the loop; returns what it did (shown under Setup & status / AI usage)."""
    if not (s.ai_triage and s.ai_enabled):
        return "off"
    if reason := await ai_usage.wait_reason(s):
        await explain(s, reason)
        return "waiting: " + reason
    hour, day = await recent_counts()
    if hour >= int(s.ai_triage_max_hour):
        await explain(s, f"the limit of {s.ai_triage_max_hour} triages per hour was reached (Settings › AI analyst)")
        return f"waiting: {hour} triages in the last hour (limit {s.ai_triage_max_hour})"
    if day >= int(s.ai_triage_max_day):
        await explain(s, f"the limit of {s.ai_triage_max_day} triages per day was reached (Settings › AI analyst)")
        return f"waiting: {day} triages in the last 24 hours (limit {s.ai_triage_max_day})"
    todo = await candidates(s, limit=1)
    await explain(s, busy=todo[0]["id"] if todo else None)
    if not todo:
        return "nothing to triage"
    res = await triage(analyst, s, todo[0]["id"])
    return f"alert #{todo[0]['id']}: {res.get('verdict') or 'failed: ' + str(res.get('error'))}"


async def loop(analyst: Any, s: Settings) -> None:
    await asyncio.sleep(90)
    # a triage that was cut off by a restart must not block its alert for ever
    await db.pool().execute("UPDATE alerts SET data = data - 'triage_running' WHERE data ? 'triage_running'")
    n = 0
    while True:
        try:
            what = await tick(analyst, s)
            await db.kv_set("ai_triage:state", {"at": datetime.now(timezone.utc).isoformat(), "what": what})
            n += 1
            if n % 240 == 0:
                await ai_usage.cleanup(s)
        except Exception:  # noqa: BLE001
            log.exception("AI triage loop")
        await asyncio.sleep(30)
