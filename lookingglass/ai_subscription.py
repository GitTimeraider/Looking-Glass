"""Usage limits of the AI analyst's models (Tools › AI Analyst › Usage & cost).

Every model (the default one and each extra model, ai_models.py) is counted for its own connection - its address and
API key - so a Claude and a ChatGPT model each show their own limits. Two kinds:

* **subscription windows** (``kind: "quota"``): with a subscription (Claude Pro / Max, ChatGPT Plus / Pro - the
  logins Claude Code and Codex use) there is no price per token: what counts is how much of the 5-hour window and of
  the week is used. When a model has no prices, the usage page shows those numbers instead of a cost, and automatic
  AI work (it uses the default model) pauses at the percentage of the setting. They come from

  - **the gateway's own usage report** (OmniRoute): ``GET <AI address>/v1/me/status`` with the model's API key answers
    ``accountQuotas`` - per connection the used percentage and reset time of every limit (Claude, Codex / ChatGPT and
    whatever else the gateway serves). The key needs "Own Cost and Token Usage" and "Shared Account Quota" switched on
    in OmniRoute. A key with the "manage" scope is asked the dashboard API instead (``/api/providers`` +
    ``/api/usage/provider-limits``), which also knows the connection names;
  - **the answers to Looking Glass's own AI requests**, when the endpoint passes the provider's headers on:
    Anthropic's ``anthropic-ratelimit-unified-5h-utilization`` / ``-7d-utilization`` (0-1) and ``-reset``, or
    ChatGPT's (Codex) ``x-codex-primary-used-percent`` / ``x-codex-secondary-used-percent`` (0-100) with
    ``-window-minutes`` and ``-reset-after-seconds`` / ``-reset-at`` - used while the gateway report is not available;

* **API rate limits** (``kind: "rate"``): with an API key the provider answers how much of its per-minute limits is
  left - OpenAI ``x-ratelimit-limit-requests`` / ``-remaining-`` / ``-reset-`` (also ``-tokens``), Anthropic
  ``anthropic-ratelimit-requests-limit`` / ``-remaining`` / ``-reset`` (also ``-tokens``, ``-input-tokens``,
  ``-output-tokens``). Shown whenever they are there (unless the setting is off); they never pause anything.

A failure only shows a message on the usage page and never stops an answer.
"""
from __future__ import annotations

import hashlib
import logging
import re
import time
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx

from . import db
from .ai_models import Profile
from .config import Settings
from .feature_config import as_float

log = logging.getLogger(__name__)

KEY = "ai:subscription"
WINDOWS = {"5h": "5-hour window", "five_hour": "5-hour window", "7d": "Week", "seven_day": "Week",
           "7d_opus": "Week (Opus)", "seven_day_opus": "Week (Opus)", "7d_sonnet": "Week (Sonnet)",
           "seven_day_sonnet": "Week (Sonnet)"}
ORDER = ["5-hour window", "Week", "Week (Opus)", "Week (Sonnet)", "Rate limit: requests", "Rate limit: tokens",
         "Rate limit: input tokens", "Rate limit: output tokens"]
_HEADER = re.compile(r"anthropic-ratelimit-unified-(\w+?)-utilization", re.I)
_CODEX = re.compile(r"x-codex-(primary|secondary)-used-percent", re.I)
_OPENAI_RATE = re.compile(r"x-ratelimit-limit-(requests|tokens)", re.I)
_ANTHROPIC_RATE = re.compile(r"anthropic-ratelimit-(requests|tokens|input-tokens|output-tokens)-limit", re.I)
_DURATION = re.compile(r"(\d+(?:\.\d+)?)(ms|h|m|s)")

_pending: dict[str, dict[str, Any]] = {}  # connection -> what the latest answer said, not yet stored
_stored_at: dict[str, float] = {}
_polled_at: dict[str, float] = {}
_poll_error: dict[str, str] = {}
_gateway: set[str] = set()  # connections whose gateway report works: the quota headers of the answers are not needed
_quiet_until = 0.0  # no gateway polls (unless forced) before this time (tests)


def reset(quiet: bool = False) -> None:
    """Forget everything kept in memory; ``quiet``: never poll a gateway unless forced (tests)."""
    global _quiet_until
    _pending.clear(), _stored_at.clear(), _polled_at.clear(), _poll_error.clear(), _gateway.clear()
    _quiet_until = float("inf") if quiet else 0.0


def conn_id(p: Profile) -> str:
    """One connection = one address + key: the limits belong to it (not to the entry, which 'Make default' swaps)."""
    raw = f"{str(p.base_url or '').strip().rstrip('/').lower()}\n{p.api_key or ''}"
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


def _profile(s: Settings, p: Profile | None) -> Profile:
    if p is not None:
        return p
    from .ai_models import default
    return default(s)


def mode(s: Settings) -> str:
    return str(s.ai_sub_usage or "auto")


def applies(s: Settings, p: Profile | None = None) -> bool:
    """Subscription windows for this model: auto = when it has no prices (a subscription has none), on, off."""
    m = mode(s)
    if m == "off":
        return False
    return m == "on" or not _profile(s, p).priced


def _when(value: Any) -> str | None:
    """Epoch seconds or an ISO time -> ISO in UTC; None when it is neither."""
    if value in (None, ""):
        return None
    try:
        secs = float(value)
        return datetime.fromtimestamp(secs / 1000 if secs > 1e11 else secs, UTC).isoformat()
    except (TypeError, ValueError, OverflowError, OSError):
        pass
    try:
        t = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return (t if t.tzinfo else t.replace(tzinfo=UTC)).astimezone(UTC).isoformat()


def _after(value: Any, now: datetime | None = None) -> str | None:
    """A duration ('6m0s', '1s', '20ms', '1h2m3.5s' or plain seconds) from now -> ISO in UTC; None when it is none."""
    text = str(value or "").strip().lower()
    if not text:
        return None
    try:
        secs = float(text)
    except ValueError:
        parts = _DURATION.findall(text)
        if not parts or "".join(n + u for n, u in parts) != text.replace(" ", ""):
            return None
        secs = sum(float(n) * {"ms": 0.001, "s": 1, "m": 60, "h": 3600}[u] for n, u in parts)
    if secs < 0:
        return None
    return ((now or datetime.now(UTC)) + timedelta(seconds=secs)).isoformat()


def _window_name(minutes: Any) -> str | None:
    try:
        m = int(float(minutes))
    except (TypeError, ValueError):
        return None
    if m == 300:
        return "5-hour window"
    if m == 10080:
        return "Week"
    if m % 1440 == 0:
        return f"{m // 1440}-day window"
    if m % 60 == 0:
        return f"{m // 60}-hour window"
    return f"{m}-minute window" if m > 0 else None


def _sorted(windows: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    return [{"name": n, **windows[n]} for n in sorted(windows, key=lambda n: ORDER.index(n) if n in ORDER else 99)]


def from_headers(headers: Any) -> list[dict[str, Any]]:
    """The windows in the response headers of an AI request ([] when there are none: a gateway that does not pass
    headers on, a local model). Subscription windows (kind quota) and API rate limits (kind rate)."""
    out: dict[str, dict[str, Any]] = {}
    names = list(headers.keys())
    for name in names:
        name = str(name)
        if m := _HEADER.fullmatch(name):  # Claude subscription: utilization 0-1
            try:
                used = float(headers[name]) * 100
            except (TypeError, ValueError):
                continue
            label = WINDOWS.get(m.group(1).lower(), m.group(1))
            out[label] = {"pct": round(max(0.0, used), 1), "kind": "quota",
                          "resets_at": _when(headers.get(f"anthropic-ratelimit-unified-{m.group(1)}-reset"))}
        elif m := _CODEX.fullmatch(name):  # ChatGPT subscription (Codex): used percent 0-100
            which = m.group(1).lower()
            try:
                used = float(headers[name])
            except (TypeError, ValueError):
                continue
            label = _window_name(headers.get(f"x-codex-{which}-window-minutes")) or (
                "5-hour window" if which == "primary" else "Week")
            reset = _when(headers.get(f"x-codex-{which}-reset-at")) or _after(headers.get(f"x-codex-{which}-reset-after-seconds"))
            out[label] = {"pct": round(max(0.0, min(100.0, used)), 1), "kind": "quota", "resets_at": reset}
        elif (m := _OPENAI_RATE.fullmatch(name)) or (m := _ANTHROPIC_RATE.fullmatch(name)):  # API rate limits
            what = m.group(1).lower()
            if name.lower().startswith("x-ratelimit"):
                remaining, reset = headers.get(f"x-ratelimit-remaining-{what}"), headers.get(f"x-ratelimit-reset-{what}")
                resets_at = _after(reset) or _when(reset)
            else:
                remaining = headers.get(f"anthropic-ratelimit-{what}-remaining")
                reset = headers.get(f"anthropic-ratelimit-{what}-reset")
                resets_at = _when(reset) or _after(reset)
            try:
                limit, left = float(headers[name]), float(remaining)
            except (TypeError, ValueError):
                continue
            if limit <= 0:
                continue
            out[f"Rate limit: {what.replace('-', ' ')}"] = {
                "pct": round(max(0.0, min(100.0, (limit - left) / limit * 100)), 1), "kind": "rate",
                "limit": int(limit), "remaining": int(left), "resets_at": resets_at}
    return _sorted(out)


def _named(found: list[tuple[str, str, float, Any]]) -> list[dict[str, Any]]:
    """[(connection, label, percent, reset)] -> windows; the connection is named only when there are several."""
    several = len({c for c, *_ in found}) > 1
    return [{"name": f"{c}: {label}" if several else label, "pct": round(max(0.0, min(100.0, pct)), 1),
             "resets_at": _when(reset), "kind": "quota"}
            for c, label, pct, reset in found]


def from_self(account_quotas: Any) -> list[dict[str, Any]]:
    """``accountQuotas`` of OmniRoute's /v1/me/status: [{provider, plan, quotas: {label: {usedPercentage, resetAt}}}]."""
    found, seen = [], {}
    for acc in account_quotas if isinstance(account_quotas, list) else []:
        if not isinstance(acc, dict) or not isinstance(acc.get("quotas"), dict):
            continue
        provider = str(acc.get("provider") or "connection")
        seen[provider] = seen.get(provider, 0) + 1
        name = provider if seen[provider] == 1 else f"{provider} #{seen[provider]}"
        for label, q in acc["quotas"].items():
            try:
                found.append((name, str(label), float(q["usedPercentage"]), q.get("resetAt")))
            except (TypeError, ValueError, KeyError, AttributeError):
                continue
    return _named(found)


def from_dashboard(connections: Any, caches: Any) -> list[dict[str, Any]]:
    """OmniRoute's dashboard API: /api/providers 'connections' + /api/usage/provider-limits 'caches'
    {connection id: {quotas / modelQuotas: {label: {used, total, resetAt, unlimited}}}}."""
    found = []
    for con in connections if isinstance(connections, list) else []:
        if not isinstance(con, dict) or con.get("isActive") is False:
            continue
        entry = (caches or {}).get(str(con.get("id") or "")) if isinstance(caches, dict) else None
        if not isinstance(entry, dict):
            continue
        name = next((str(con[f]).strip() for f in ("displayName", "name", "email") if str(con.get(f) or "").strip()),
                    str(con.get("provider") or "connection"))
        for label, q in {**(entry.get("quotas") or {}), **(entry.get("modelQuotas") or {})}.items():
            try:
                if q.get("unlimited") or float(q["total"]) <= 0:
                    continue
                found.append((name, str(label), float(q["used"]) / float(q["total"]) * 100, q.get("resetAt")))
            except (TypeError, ValueError, KeyError, AttributeError):
                continue
    return _named(found)


def note(headers: Any, p: Profile | None = None) -> None:
    """Called with the headers of every answer of the AI endpoint of model ``p``. Never raises; nothing is stored
    here (flush)."""
    try:
        windows = from_headers(headers)
        if not windows:
            return
        conn = conn_id(p) if p is not None else ""
        now = datetime.now(UTC).isoformat()
        quota = [w for w in windows if w.get("kind") != "rate"]
        rate = [w for w in windows if w.get("kind") == "rate"]
        cur = _pending.setdefault(conn, {})
        if quota:
            cur["quota"] = {"windows": quota, "source": "answers", "at": now}
        if rate:
            cur["rate"] = {"windows": rate, "source": "answers", "at": now}
    except Exception:  # noqa: BLE001
        return


def _key(conn: str, rate: bool = False) -> str:
    return f"{KEY}:{conn}" + (":rate" if rate else "")


async def flush(conn: str | None = None) -> None:
    """Store what the latest answers said (at most twice a minute per connection). Never raises."""
    for c in [conn] if conn is not None else list(_pending):
        data = _pending.get(c)
        if not data:
            continue
        if c in _gateway:
            data.pop("quota", None)
        if not data or time.monotonic() - _stored_at.get(c, 0.0) < 30:
            continue
        _pending.pop(c, None)
        _stored_at[c] = time.monotonic()
        try:
            if "quota" in data:
                await db.kv_set(_key(c), data["quota"])
            if "rate" in data:
                await db.kv_set(_key(c, True), data["rate"])
        except Exception:  # noqa: BLE001
            log.debug("AI usage limits not stored", exc_info=True)


def gateway_base(p: Profile | Settings) -> str:
    """The address of the gateway: the AI address without its /v1 (OmniRoute serves its own API next to it)."""
    base = p.base_url if isinstance(p, Profile) else p.ai_base_url
    return re.sub(r"/v1/?$", "", str(base or "").strip().rstrip("/"), flags=re.I)


async def _get(client: httpx.AsyncClient, url: str) -> tuple[int, Any]:
    r = await client.get(url)
    try:
        return r.status_code, r.json()
    except ValueError:
        return r.status_code, None


async def poll(s: Settings, p: Profile | None = None, force: bool = False) -> str:
    """Ask the gateway (the model's own address and key) for the usage of its connections, at most every
    ``ai_sub_minutes``. Returns the problem ('' = fine, or the address is no gateway that reports usage); the stored
    numbers stay as they were when it fails."""
    p = _profile(s, p)
    conn = conn_id(p)
    base, key = gateway_base(p), str(p.api_key or "").strip()
    if not base or not key:
        return ""
    if not force and time.monotonic() < _quiet_until:
        return _poll_error.get(conn, "")
    last = _polled_at.get(conn)
    if not force and last and time.monotonic() - last < max(1, int(s.ai_sub_minutes)) * 60:
        return _poll_error.get(conn, "")
    _polled_at[conn] = time.monotonic()
    try:
        async with httpx.AsyncClient(timeout=8, headers={"Authorization": f"Bearer {key}", "Accept": "application/json"}) as client:
            code, data = await _get(client, base + "/v1/me/status")
            windows, problem = [], ""
            if code < 400 and isinstance(data, dict) and isinstance(data.get("accountQuotas"), list):
                windows = from_self(data["accountQuotas"])
                problem = "" if windows else "the gateway knows no usage limits for the connections of this API key"
            else:
                if code in (401, 403):
                    problem = ("the gateway does not let this API key read its usage: in OmniRoute, switch on 'Own Cost and "
                               "Token Usage' and 'Shared Account Quota' for the key of this model")
                elif code < 400 and isinstance(data, dict):
                    problem = "in OmniRoute, switch on 'Shared Account Quota' for the key of this model"
                # a key with the 'manage' scope: the dashboard API
                pcode, providers = await _get(client, base + "/api/providers")
                if pcode < 400 and isinstance(providers, dict):
                    lcode, limits = await _get(client, base + "/api/usage/provider-limits")
                    if lcode < 400 and isinstance(limits, dict):
                        windows = from_dashboard(providers.get("connections"), limits.get("caches"))
                        problem = "" if windows else problem
        if windows:
            await db.kv_set(_key(conn), {"windows": windows, "source": "gateway", "at": datetime.now(UTC).isoformat()})
            _gateway.add(conn)
        else:
            _gateway.discard(conn)
        # an address that knows neither API (Anthropic or OpenAI itself, Ollama ...) is no problem: nothing to ask
        _poll_error[conn] = problem
    except httpx.HTTPError as exc:
        _poll_error[conn] = f"the gateway's usage report could not be read: {exc or type(exc).__name__}"
    except Exception as exc:  # noqa: BLE001
        log.debug("AI usage poll failed", exc_info=True)
        _poll_error[conn] = f"the gateway's usage report could not be read: {type(exc).__name__}"
    return _poll_error[conn]


def current(data: Any, now: datetime | None = None) -> list[dict[str, Any]]:
    """The stored windows as they stand now: a window whose reset time has passed is empty again."""
    now = now or datetime.now(UTC)
    out = []
    for w in (data or {}).get("windows") or []:
        w = dict(w)
        w.setdefault("kind", "quota")
        if w.get("resets_at"):
            try:
                if datetime.fromisoformat(w["resets_at"]) <= now:
                    w.update(pct=0.0, resets_at=None, reset=True)
                    if w.get("limit"):
                        w["remaining"] = w["limit"]
            except ValueError:
                w["resets_at"] = None
        out.append(w)
    return out


async def state(s: Settings, p: Profile | None = None, force: bool = False) -> dict[str, Any]:
    """The limits of one model for the usage page: {applies, windows: [{name, pct, resets_at, kind}], rate: [...],
    source, at, error, pause_pct, paused}. ``applies``: subscription windows are shown (no prices, or 'on')."""
    p = _profile(s, p)
    if mode(s) == "off":
        return {"applies": False, "windows": [], "rate": []}
    conn = conn_id(p)
    await flush(conn)
    rate_data = await db.kv_get(_key(conn, True)) or {}
    out: dict[str, Any] = {"applies": applies(s, p), "windows": [], "rate": current(rate_data), "rate_at": rate_data.get("at")}
    if not out["applies"]:
        return out
    error = await poll(s, p, force)
    data = await db.kv_get(_key(conn))
    if data is None and p.is_default:  # stored before there were several models
        data = await db.kv_get(KEY)
    data = data or {}
    windows = current(data)
    limit = as_float(s.ai_sub_pause_pct)
    out.update(windows=windows, source=data.get("source"), at=data.get("at"), error=error, pause_pct=limit,
               paused=limit > 0 and any(w["pct"] >= limit for w in windows))
    return out


async def over_limit(s: Settings) -> bool:
    """True when automatic AI work (it uses the default model) has to wait: a subscription window of the default
    model is used up to the percentage of the setting."""
    if as_float(s.ai_sub_pause_pct) <= 0 or not applies(s):
        return False
    try:
        return bool((await state(s)).get("paused"))
    except Exception:  # noqa: BLE001
        return False
