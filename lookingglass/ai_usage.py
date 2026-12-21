"""What the AI analyst costs (AI Analyst › Usage & cost, Settings › AI analyst › prices and budget).

Every request to the model is one row in ``ai_usage``: what it was for (chat / report / triage / search), the model and
the tokens in and out - as the endpoint reported them, or estimated (characters / 4) when it reports nothing. Each model
(the default one and the extra models, ai_models.py) has its own prices, so a request costs what its provider charges;
the page shows the totals and every model on its own. With a subscription instead of a price per token, the 5-hour and
weekly window take the place of the cost (ai_subscription.py); with an API key the provider's rate limits are shown
next to it. The price per million tokens is a setting, so the cost follows whatever your provider charges; with a
monthly budget (all models together) the
automatic work (alert triage, the analysis of scheduled reports) stops when it is used up. Your own questions never
stop.
"""
from __future__ import annotations

import json
import logging
from typing import Any

from . import ai_models, ai_subscription, db
from .config import Settings
from .feature_config import as_float

log = logging.getLogger(__name__)

KINDS = ("chat", "report", "triage", "search", "other")


def cost_of(s: Settings, tokens_in: int, tokens_out: int, profile: ai_models.Profile | None = None) -> float:
    """What a request cost with the prices of its model (the default model when none is given)."""
    return (profile or ai_models.default(s)).cost(tokens_in, tokens_out)


def estimate(messages: list[dict[str, Any]], answer: dict[str, Any]) -> tuple[int, int]:
    """Tokens of a request the endpoint gave no numbers for: about four characters per token."""
    try:
        sent = len(json.dumps(messages, ensure_ascii=False))
    except (TypeError, ValueError):
        sent = sum(len(str(m.get("content") or "")) for m in messages)
    got = len(str(answer.get("content") or "")) + sum(
        len(str((c.get("function") or {}).get("arguments") or "")) + 20 for c in answer.get("tool_calls") or [])
    return max(1, sent // 4), max(1, got // 4)


def read_usage(usage: Any) -> tuple[int, int] | None:
    """(in, out) from an OpenAI-compatible ``usage`` object (also Anthropic-style names); None when it has none."""
    if not isinstance(usage, dict):
        return None
    tin = usage.get("prompt_tokens", usage.get("input_tokens"))
    tout = usage.get("completion_tokens", usage.get("output_tokens"))
    if tin is None and tout is None:
        return None
    try:
        return int(tin or 0), int(tout or 0)
    except (TypeError, ValueError):
        return None


async def record(s: Settings, kind: str, ref: Any, usage: Any, messages: list[dict[str, Any]], answer: dict[str, Any],
                 profile: ai_models.Profile | None = None) -> None:
    """Never raises: counting must not break an answer. ``profile``: the model the request went to (default model)."""
    try:
        p = profile or ai_models.default(s)
        got = read_usage(usage)
        estimated = got is None
        tin, tout = got or estimate(messages, answer)
        await db.pool().execute(
            "INSERT INTO ai_usage (kind, ref, model, tokens_in, tokens_out, estimated, cost, profile, profile_name) "
            "VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
            kind if kind in KINDS else "other", str(ref) if ref is not None else None, p.model, tin, tout, estimated,
            p.cost(tin, tout), p.id, p.name)
        await ai_subscription.flush(ai_subscription.conn_id(p))
    except Exception:  # noqa: BLE001
        log.debug("AI usage not recorded", exc_info=True)


async def month_cost() -> float:
    return float(await db.pool().fetchval(
        "SELECT coalesce(sum(cost), 0) FROM ai_usage WHERE ts >= date_trunc('month', now())") or 0)


async def over_budget(s: Settings) -> bool:
    """True when automatic AI work has to wait: a monthly budget is set and this month's cost has reached it, or -
    with a subscription - the 5-hour window or the week is used up to the percentage of the setting."""
    if await ai_subscription.over_limit(s):
        return True
    budget = as_float(s.ai_budget_month)
    if budget <= 0:
        return False
    try:
        return await month_cost() >= budget
    except Exception:  # noqa: BLE001
        return False


async def wait_reason(s: Settings) -> str:
    """Why automatic AI work waits, as a sentence ('' = it does not)."""
    if await ai_subscription.over_limit(s):
        return ("the 5-hour window or the week of the subscription is used up to the percentage of Settings › AI analyst › "
                "Subscription: pause automatic AI work")
    if await over_budget(s):
        return "this month's AI budget (Settings › AI analyst › Monthly budget) is used up"
    return ""


async def summary(s: Settings, days: int = 30) -> dict[str, Any]:
    pool = db.pool()
    month = await pool.fetchrow(
        "SELECT coalesce(sum(tokens_in), 0)::bigint tin, coalesce(sum(tokens_out), 0)::bigint tout, coalesce(sum(cost), 0) cost, "
        "count(*) requests, bool_or(estimated) estimated FROM ai_usage WHERE ts >= date_trunc('month', now())")
    by_kind = await pool.fetch(
        "SELECT kind, count(*) requests, count(DISTINCT ref) FILTER (WHERE ref IS NOT NULL) runs, sum(tokens_in)::bigint tin, "
        "sum(tokens_out)::bigint tout, sum(cost) cost FROM ai_usage WHERE ts > now() - make_interval(days => $1) "
        "GROUP BY 1 ORDER BY 6 DESC, 4 DESC", days)
    by_day = await pool.fetch(
        "SELECT date_trunc('day', ts) AS day, kind, sum(tokens_in + tokens_out)::bigint tokens, sum(cost) cost "
        "FROM ai_usage WHERE ts > now() - make_interval(days => $1) GROUP BY 1, 2 ORDER BY 1", days)
    by_model = await pool.fetch(
        "SELECT coalesce(profile, 'default') profile, model, max(profile_name) profile_name, count(*) requests, "
        "sum(tokens_in)::bigint tin, sum(tokens_out)::bigint tout, sum(cost) cost "
        "FROM ai_usage WHERE ts > now() - make_interval(days => $1) GROUP BY 1, 2 ORDER BY 7 DESC, 5 DESC", days)
    # this month per model entry: the cards at the top of the page
    month_by = {r["profile"]: dict(r) for r in await pool.fetch(
        "SELECT coalesce(profile, 'default') profile, count(*) requests, coalesce(sum(tokens_in), 0)::bigint tin, "
        "coalesce(sum(tokens_out), 0)::bigint tout, coalesce(sum(cost), 0) cost, bool_or(estimated) estimated "
        "FROM ai_usage WHERE ts >= date_trunc('month', now()) GROUP BY 1")}
    runs = await pool.fetch(
        "SELECT kind, ref, max(ts) ts, count(*) requests, sum(tokens_in)::bigint tin, sum(tokens_out)::bigint tout, "
        "sum(cost) cost, bool_or(estimated) estimated, max(model) model, "
        "string_agg(DISTINCT CASE WHEN profile_name IS NULL OR profile_name = model THEN model "
        "ELSE profile_name || ' · ' || model END, ', ') models FROM ai_usage "
        "WHERE ts > now() - make_interval(days => $1) GROUP BY kind, ref, CASE WHEN ref IS NULL THEN id END "
        "ORDER BY 3 DESC LIMIT 200", days)
    budget = as_float(s.ai_budget_month)
    profiles = ai_models.every(s)
    empty = {"requests": 0, "tin": 0, "tout": 0, "cost": 0.0, "estimated": False}
    def month_of(p: ai_models.Profile) -> dict[str, Any]:
        got = dict(month_by.get(p.id) or {})
        old = month_by.get(ai_models.DEFAULT) if p.is_default and p.id != ai_models.DEFAULT else None
        if old:  # requests recorded before there were several models went to the default one
            for k in ("requests", "tin", "tout", "cost"):
                got[k] = (got.get(k) or 0) + (old.get(k) or 0)
            got["estimated"] = bool(got.get("estimated") or old.get("estimated"))
        return {**empty, **got}
    models = [{**p.public(), "priced": p.priced, "month": month_of(p)} for p in profiles]
    return db.jsonable({
        "days": days, "month": dict(month), "by_kind": [dict(r) for r in by_kind], "by_day": [dict(r) for r in by_day],
        "by_model": [dict(r) for r in by_model], "runs": [dict(r) for r in runs],
        "prices": {"in": as_float(s.ai_price_in), "out": as_float(s.ai_price_out), "currency": s.ai_currency or "",
                   "set": any(p.priced for p in profiles)},
        "models": models,
        "budget": budget, "over_budget": budget > 0 and float(month["cost"]) >= budget, "model": s.ai_model})


async def cleanup(s: Settings) -> None:
    await db.pool().execute("DELETE FROM ai_usage WHERE ts < now() - make_interval(days => $1)",
                            max(30, int(s.ai_usage_keep_days)))
