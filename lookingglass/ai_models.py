"""The models of the AI analyst (Settings › AI analyst).

The **default model** is the one in the settings (API base URL, API key, model, prices): alert triage, scheduled and
manual reports, plain-language search and new conversations use it. **Extra models** (table ``ai_models``) can be
picked per conversation on the AI Analyst page - another provider (OpenAI / ChatGPT next to Claude), a cheaper or a
local model. Each one has its own address, key and prices, so its tokens, cost and usage limits are counted for it.

The extra models are kept in memory (one process: the web UI and the background work share it) and read again after
every change. "Make default" swaps an extra model with the default one.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any

from . import crypto, db
from .config import Settings
from .feature_config import as_float

log = logging.getLogger(__name__)

DEFAULT = "default"
_extras: list["Profile"] = []


@dataclass(frozen=True)
class Profile:
    id: str  # "default" or the ai_models row id
    name: str
    base_url: str
    api_key: str
    model: str
    price_in: float = 0.0
    price_out: float = 0.0

    @property
    def is_default(self) -> bool:
        return self.id == DEFAULT

    @property
    def enabled(self) -> bool:
        # the default model needs a key (as before); an extra one may go without (Ollama, LM Studio)
        return bool(self.base_url and self.model and (self.api_key or not self.is_default))

    @property
    def priced(self) -> bool:
        return self.price_in > 0 or self.price_out > 0

    def cost(self, tokens_in: int, tokens_out: int) -> float:
        return round(tokens_in / 1e6 * self.price_in + tokens_out / 1e6 * self.price_out, 6)

    def headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.api_key}"} if self.api_key else {}

    def public(self) -> dict[str, Any]:
        """For the UI: never the key, only whether one is set."""
        return {"id": self.id, "name": self.name, "model": self.model, "base_url": self.base_url,
                "price_in": self.price_in, "price_out": self.price_out, "key_set": bool(self.api_key),
                "default": self.is_default, "enabled": self.enabled}


def default(s: Settings) -> Profile:
    return Profile(DEFAULT, str(getattr(s, "ai_name", "") or "").strip() or s.ai_model or "Default", s.ai_base_url or "",
                   s.ai_api_key or "", s.ai_model or "", as_float(s.ai_price_in), as_float(s.ai_price_out))


def extras() -> list[Profile]:
    return list(_extras)


def every(s: Settings) -> list[Profile]:
    return [default(s), *_extras]


def get(s: Settings, pid: Any = None) -> Profile:
    """The model entry ``pid`` (None / '' / 'default' = the default model). LookupError when it does not exist."""
    key = str(pid or "").strip()
    if not key or key == DEFAULT:
        return default(s)
    for p in _extras:
        if p.id == key:
            return p
    raise LookupError("This model does not exist (any more) - pick another one (Settings › AI analyst › Extra models).")


def find(s: Settings, pid: Any = None) -> Profile:
    """Like get, but an unknown entry is the default model (a conversation whose model was removed)."""
    try:
        return get(s, pid)
    except LookupError:
        return default(s)


def public(s: Settings) -> list[dict[str, Any]]:
    return [p.public() for p in every(s)]


def _row(r: Any) -> Profile:
    return Profile(str(r["id"]), r["name"], r["base_url"], crypto.decrypt(r["api_key"]) if r["api_key"] else "",
                   r["model"], as_float(r["price_in"]), as_float(r["price_out"]))


async def load() -> None:
    """Read the extra models (at the start and after every change). Never raises: no extra models then."""
    global _extras
    try:
        rows = await db.pool().fetch("SELECT * FROM ai_models ORDER BY id")
        _extras = [_row(r) for r in rows]
    except Exception:  # noqa: BLE001
        log.exception("AI models could not be read")


def _price(label: str, value: Any) -> str:
    v = str(value if value is not None else "0").strip() or "0"
    try:
        n = float(v.replace(",", "."))
    except ValueError as exc:
        raise ValueError(f"{label}: must be a number") from exc
    if n < 0:
        raise ValueError(f"{label}: must not be negative")
    return v


def clean(payload: dict[str, Any]) -> dict[str, str]:
    """Checked values of an extra model; ValueError says what is wrong. api_key: '' = keep the stored one."""
    name = str(payload.get("name") or "").strip()
    base = str(payload.get("base_url") or "").strip()
    model = str(payload.get("model") or "").strip()
    if not name:
        raise ValueError("Name: enter a name, e.g. ChatGPT")
    if len(name) > 60:
        raise ValueError("Name: at most 60 characters")
    if not base.startswith(("http://", "https://")):
        raise ValueError("API base URL: must start with http:// or https://")
    if not model:
        raise ValueError("Model: enter the model name, e.g. gpt-5")
    return {"name": name, "base_url": base, "model": model, "api_key": str(payload.get("api_key") or "").strip(),
            "price_in": _price("Price per million input tokens", payload.get("price_in")),
            "price_out": _price("Price per million output tokens", payload.get("price_out"))}


async def save(payload: dict[str, Any], pid: Any = None) -> Profile:
    """Add (pid None) or change an extra model. A key left empty keeps the stored one; ``clear_key`` removes it."""
    v = clean(payload)
    pool = db.pool()
    if pid is None:
        row = await pool.fetchrow(
            "INSERT INTO ai_models (name, base_url, api_key, model, price_in, price_out) VALUES ($1, $2, $3, $4, $5, $6) "
            "RETURNING *", v["name"], v["base_url"], crypto.encrypt(v["api_key"]) if v["api_key"] else "", v["model"],
            v["price_in"], v["price_out"])
    else:
        key_sql = "api_key"
        args: list[Any] = [int(pid), v["name"], v["base_url"], v["model"], v["price_in"], v["price_out"]]
        if v["api_key"]:
            key_sql = "$7"
            args.append(crypto.encrypt(v["api_key"]))
        elif payload.get("clear_key"):
            key_sql = "''"
        row = await pool.fetchrow(
            f"UPDATE ai_models SET name = $2, base_url = $3, model = $4, price_in = $5, price_out = $6, api_key = {key_sql} "
            "WHERE id = $1 RETURNING *", *args)
        if not row:
            raise LookupError("This model does not exist (any more).")
    await load()
    return _row(row)


async def delete(pid: Any) -> bool:
    n = await db.pool().fetchval("WITH d AS (DELETE FROM ai_models WHERE id = $1 RETURNING 1) SELECT count(*) FROM d", int(pid))
    # conversations held with it continue with the default model
    await db.pool().execute("UPDATE ai_chats SET model_id = NULL WHERE model_id = $1", str(pid))
    await load()
    return bool(n)


async def make_default(s: Settings, pid: Any) -> None:
    """Swap an extra model with the default one: the extra model's connection becomes the settings' AI connection,
    the former default model takes its place in the list. Conversations keep the model they were held with."""
    from . import app_config
    extra = get(s, pid)
    if extra.is_default:
        return
    old = default(s)
    old_name = str(getattr(s, "ai_name", "") or "").strip() or old.model or "Previous default"
    await app_config.save(s, {"ai_base_url": extra.base_url, "ai_api_key": extra.api_key or None, "ai_model": extra.model,
                              "ai_name": extra.name, "ai_price_in": _fmt(extra.price_in), "ai_price_out": _fmt(extra.price_out)})
    await db.pool().execute(
        "UPDATE ai_models SET name = $2, base_url = $3, api_key = $4, model = $5, price_in = $6, price_out = $7 WHERE id = $1",
        int(extra.id), old_name[:60], old.base_url, crypto.encrypt(old.api_key) if old.api_key else "", old.model,
        _fmt(old.price_in), _fmt(old.price_out))
    # the conversations follow their connection: held with the extra model -> now the default one, and the other way
    await db.pool().execute(
        "UPDATE ai_chats SET model_id = CASE WHEN model_id = $1 THEN NULL ELSE $1 END "
        "WHERE model_id = $1 OR model_id IS NULL OR model_id = 'default'", extra.id)
    await load()


def _fmt(n: float) -> str:
    return f"{n:g}"


async def test(p: Profile) -> dict[str, Any]:
    """One tiny request to the model (Settings › Test connection): {ok, reply, model} or {ok: False, error}. The
    answer's headers count for the usage limits, so they show on the usage page right away."""
    import httpx

    from . import ai_subscription
    if not (p.base_url and p.model):
        return {"ok": False, "error": "base URL and model are required"}
    body = {"model": p.model, "max_tokens": 20, "messages": [{"role": "user", "content": "Reply with the single word OK."}]}
    try:
        async with httpx.AsyncClient(base_url=p.base_url.rstrip("/") + "/", timeout=60, headers=p.headers()) as client:
            r = await client.post("chat/completions", json=body)
        ai_subscription.note(r.headers, p)
        if r.status_code >= 400:
            return {"ok": False, "error": f"HTTP {r.status_code}: {r.text[:300]}"}
        return {"ok": True, "reply": (r.json()["choices"][0]["message"].get("content") or "")[:100], "model": p.model}
    except (httpx.HTTPError, ValueError, KeyError, IndexError, TypeError) as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
