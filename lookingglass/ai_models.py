"""The AI analyst's API connections and models (Settings › AI analyst).

Two lists:

* **API connections** (table ``ai_api_connections``): a name, an OpenAI-compatible address and its API key (encrypted).
* **Models** (table ``ai_api_models``): your name for a model, the connection it goes through, the provider's model
  name and its prices per million tokens. **Load models** asks a connection which models it offers
  (``GET <address>/models``), so several are added at once.

One model is the **default**: alert triage, scheduled and manual reports, plain-language search and new conversations
use it; every model can be picked per conversation on the AI Analyst page. Each model's tokens and cost are counted
for it, and the usage limits (ai_subscription.py) for its connection.

The rest of Looking Glass reads the default model from the settings (``ai_base_url``, ``ai_api_key``, ``ai_model``,
``ai_name``, ``ai_price_in``, ``ai_price_out``): those are no longer edited in the UI but kept in step with the default
model here (``apply``). The settings of an installation from before the two lists become its first connection and
default model, once. Everything is kept in memory (one process: the web UI and the background work share it) and
read again after every change.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from . import app_config, crypto, db
from .config import Settings
from .feature_config import as_float

log = logging.getLogger(__name__)

DEFAULT = "default"  # the default model, whichever it is
MIGRATED = "ai:models_migrated"
MAX_MODELS = 200
_conns: list["Connection"] = []
_models: list["ModelRow"] = []
_loaded = False


@dataclass(frozen=True)
class Profile:
    """One model the analyst can ask: where (address, key), which model, what it costs."""
    id: str  # the ai_api_models id; "default" when there are no lists (tests, before the first start)
    name: str  # your name for the model
    base_url: str
    api_key: str
    model: str
    price_in: float = 0.0
    price_out: float = 0.0
    default: bool = False
    connection: str = ""
    connection_name: str = ""

    @property
    def is_default(self) -> bool:
        return self.default or self.id == DEFAULT

    @property
    def enabled(self) -> bool:
        return bool(self.base_url and self.model and self.api_key)

    @property
    def priced(self) -> bool:
        return self.price_in > 0 or self.price_out > 0

    def cost(self, tokens_in: int, tokens_out: int) -> float:
        return round(tokens_in / 1e6 * self.price_in + tokens_out / 1e6 * self.price_out, 6)

    def headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.api_key}"} if self.api_key else {}

    def public(self) -> dict[str, Any]:
        """For the UI: never the key. ``conn``: models with the same value share an address and key, and so their
        usage limits."""
        from .ai_subscription import conn_id
        return {"id": self.id, "name": self.name, "model": self.model, "base_url": self.base_url,
                "price_in": self.price_in, "price_out": self.price_out, "key_set": bool(self.api_key),
                "default": self.is_default, "enabled": self.enabled, "conn": conn_id(self),
                "connection": self.connection, "connection_name": self.connection_name or host(self.base_url)}


@dataclass(frozen=True)
class Connection:
    id: str
    name: str
    base_url: str
    api_key: str

    def public(self) -> dict[str, Any]:
        return {"id": self.id, "name": self.name, "base_url": self.base_url, "key_set": bool(self.api_key),
                "models": sum(1 for m in _models if m.connection_id == self.id)}


@dataclass(frozen=True)
class ModelRow:
    id: str
    name: str
    connection_id: str
    model: str
    price_in: str
    price_out: str
    is_default: bool


def host(url: str) -> str:
    try:
        return urlsplit(url or "").hostname or url or ""
    except ValueError:
        return url or ""


def _profile(m: ModelRow) -> Profile:
    c = next((c for c in _conns if c.id == m.connection_id), Connection("", "?", "", ""))
    return Profile(m.id, m.name, c.base_url, c.api_key, m.model, as_float(m.price_in), as_float(m.price_out),
                   m.is_default, c.id, c.name)


def default(s: Settings) -> Profile:
    """The default model. Read from the settings, which ``apply`` keeps in step with the lists."""
    row = next((m for m in _models if m.is_default), None) if _loaded else None
    if row is not None:
        return _profile(row)
    return Profile(DEFAULT, str(getattr(s, "ai_name", "") or "").strip() or s.ai_model or "Default", s.ai_base_url or "",
                   s.ai_api_key or "", s.ai_model or "", as_float(s.ai_price_in), as_float(s.ai_price_out), True)


def connections() -> list[Connection]:
    return list(_conns)


def every(s: Settings) -> list[Profile]:
    """Every model, the default one first."""
    if not (_loaded and _models):
        return [default(s)]
    out = [_profile(m) for m in _models]
    return sorted(out, key=lambda p: not p.is_default)


def get(s: Settings, pid: Any = None) -> Profile:
    """The model ``pid`` (None / '' / 'default' = the default model). LookupError when it does not exist."""
    key = str(pid or "").strip()
    if not key or key == DEFAULT:
        return default(s)
    for m in _models:
        if m.id == key:
            return _profile(m)
    raise LookupError("This model does not exist (any more) - pick another one (Settings › AI analyst › Models).")


def find(s: Settings, pid: Any = None) -> Profile:
    """Like get, but an unknown model is the default one (a conversation whose model was removed)."""
    try:
        return get(s, pid)
    except LookupError:
        return default(s)


def public(s: Settings) -> list[dict[str, Any]]:
    return [p.public() for p in every(s)]


def apply(s: Settings) -> None:
    """Put the default model into the settings, where the rest of Looking Glass reads it."""
    row = next((m for m in _models if m.is_default), None)
    if row is None:  # no model: the AI is not set up
        s.ai_api_key, s.ai_model, s.ai_name = "", "", ""
        return
    p = _profile(row)
    s.ai_base_url, s.ai_api_key, s.ai_model, s.ai_name = p.base_url, p.api_key, p.model, p.name
    s.ai_price_in, s.ai_price_out = row.price_in, row.price_out


def _guess_name(url: str) -> str:
    h = host(url).lower()
    for part, name in (("anthropic.com", "Anthropic"), ("openai.com", "OpenAI"), ("openrouter.ai", "OpenRouter"),
                       ("googleapis.com", "Google"), ("mistral.ai", "Mistral")):
        if h.endswith(part):
            return name
    return host(url) or "AI"


async def _migrate(s: Settings) -> None:
    """Once: the AI settings of before the two lists become the first connection and the default model."""
    pool = db.pool()
    if await db.kv_get(MIGRATED):
        return
    if not await pool.fetchval("SELECT count(*) FROM ai_api_models") and s.ai_base_url and s.ai_model and s.ai_api_key:
        cid = await pool.fetchval("INSERT INTO ai_api_connections (name, base_url, api_key) VALUES ($1, $2, $3) RETURNING id",
                                  _guess_name(s.ai_base_url), s.ai_base_url, crypto.encrypt(s.ai_api_key))
        await pool.execute(
            "INSERT INTO ai_api_models (name, connection_id, model, price_in, price_out, is_default) "
            "VALUES ($1, $2, $3, $4, $5, true)", (str(getattr(s, "ai_name", "") or "").strip() or s.ai_model)[:60],
            cid, s.ai_model, str(s.ai_price_in or "0"), str(s.ai_price_out or "0"))
        log.info("AI analyst: the settings became the connection '%s' with the default model %s", _guess_name(s.ai_base_url), s.ai_model)
    # the extra models of the first version (table ai_models: one address + key per model): one connection per
    # address + key, the models under it
    if await pool.fetchval("SELECT to_regclass('ai_models') IS NOT NULL"):
        made: dict[tuple[str, str], int] = {}
        for r in await pool.fetch("SELECT * FROM ai_models ORDER BY id"):
            key = crypto.decrypt(r["api_key"]) if r["api_key"] else ""
            if (r["base_url"], key) not in made:
                made[(r["base_url"], key)] = await pool.fetchval(
                    "INSERT INTO ai_api_connections (name, base_url, api_key) VALUES ($1, $2, $3) RETURNING id",
                    r["name"], r["base_url"], r["api_key"] or "")
            mid = await pool.fetchval(
                "INSERT INTO ai_api_models (name, connection_id, model, price_in, price_out) VALUES ($1, $2, $3, $4, $5) "
                "RETURNING id", r["name"], made[(r["base_url"], key)], r["model"], r["price_in"], r["price_out"])
            await pool.execute("UPDATE ai_chats SET model_id = $1 WHERE model_id = $2", str(mid), str(r["id"]))
        if made:
            log.info("AI analyst: %d model(s) of the first version moved to the Models list", sum(1 for _ in made))
    await db.kv_set(MIGRATED, True)


async def load(s: Settings) -> None:
    """Read both lists (at the start and after every change) and put the default model into the settings."""
    global _conns, _models, _loaded
    try:
        await _migrate(s)
        pool = db.pool()
        _conns = [Connection(str(r["id"]), r["name"], r["base_url"], crypto.decrypt(r["api_key"]) if r["api_key"] else "")
                  for r in await pool.fetch("SELECT * FROM ai_api_connections ORDER BY id")]
        _models = [ModelRow(str(r["id"]), r["name"], str(r["connection_id"]), r["model"], r["price_in"], r["price_out"],
                            r["is_default"]) for r in await pool.fetch("SELECT * FROM ai_api_models ORDER BY id")]
        if _models and not any(m.is_default for m in _models):  # always one default while there are models
            await pool.execute("UPDATE ai_api_models SET is_default = true WHERE id = $1", int(_models[0].id))
            _models[0] = ModelRow(**{**_models[0].__dict__, "is_default": True})
        _loaded = True
        apply(s)
    except Exception:  # noqa: BLE001
        log.exception("AI connections and models could not be read")


# ------------------------------------------------------------------ checks ---
def _price(label: str, value: Any) -> str:
    v = str(value if value is not None else "0").strip() or "0"
    try:
        n = float(v.replace(",", "."))
    except ValueError as exc:
        raise ValueError(f"{label}: must be a number") from exc
    if n < 0:
        raise ValueError(f"{label}: must not be negative")
    return v


def _name(value: Any, what: str) -> str:
    name = str(value or "").strip()
    if not name:
        raise ValueError(f"Name: enter a name for the {what}")
    if len(name) > 60:
        raise ValueError("Name: at most 60 characters")
    return name


def clean_connection(payload: dict[str, Any]) -> dict[str, str]:
    base = str(payload.get("base_url") or "").strip()
    if not base.startswith(("http://", "https://")):
        raise ValueError("API base URL: must start with http:// or https://")
    return {"name": _name(payload.get("name") or _guess_name(base), "connection"), "base_url": base,
            "api_key": str(payload.get("api_key") or "").strip()}


def clean_model(payload: dict[str, Any]) -> dict[str, str]:
    model = str(payload.get("model") or "").strip()
    if not model:
        raise ValueError("Model: enter the provider's model name, e.g. gpt-5")
    cid = str(payload.get("connection_id") or "").strip()
    if not any(c.id == cid for c in _conns):
        raise ValueError("Connection: pick the API connection this model goes through")
    return {"name": _name(payload.get("name") or model, "model"), "connection_id": cid, "model": model,
            "price_in": _price("Price per million input tokens", payload.get("price_in")),
            "price_out": _price("Price per million output tokens", payload.get("price_out"))}


# ------------------------------------------------------------- connections ---
def stored_key(cid: Any, base_url: str) -> str:
    """The stored key of a connection, for use with ``base_url``. ValueError when that is another server: a key only
    goes to the server it was entered for."""
    c = next((c for c in _conns if c.id == str(cid)), None)
    if c is None or not c.api_key:
        return ""
    if not app_config.same_server(c.base_url, base_url):
        raise ValueError("API key: enter it again - the address is another server than the one the stored key is for")
    return c.api_key


async def save_connection(s: Settings, payload: dict[str, Any], cid: Any = None) -> Connection:
    """Add (cid None) or change a connection. A key left empty keeps the stored one; ``clear_key`` removes it."""
    v = clean_connection(payload)
    pool = db.pool()
    if cid is None:
        if not v["api_key"]:
            raise ValueError("API key: enter it (a local model without one: any word, e.g. none)")
        row = await pool.fetchrow("INSERT INTO ai_api_connections (name, base_url, api_key) VALUES ($1, $2, $3) RETURNING *",
                                  v["name"], v["base_url"], crypto.encrypt(v["api_key"]))
    else:
        if not v["api_key"] and not payload.get("clear_key"):
            stored_key(cid, v["base_url"])  # refuses to take the stored key along to another server
        args: list[Any] = [int(cid), v["name"], v["base_url"]]
        key_sql = "api_key"
        if v["api_key"]:
            key_sql = "$4"
            args.append(crypto.encrypt(v["api_key"]))
        elif payload.get("clear_key"):
            key_sql = "''"
        row = await pool.fetchrow(f"UPDATE ai_api_connections SET name = $2, base_url = $3, api_key = {key_sql} "
                                  "WHERE id = $1 RETURNING *", *args)
        if not row:
            raise LookupError("This connection does not exist (any more).")
    await load(s)
    return next(c for c in _conns if c.id == str(row["id"]))


async def delete_connection(s: Settings, cid: Any) -> bool:
    """Remove a connection with its models. Not the one of the default model while other models are left."""
    cid = str(int(cid))
    mine = [m for m in _models if m.connection_id == cid]
    if any(m.is_default for m in mine) and len(mine) < len(_models):
        raise ValueError("The default model goes through this connection: make another model the default first.")
    n = await db.pool().fetchval("WITH d AS (DELETE FROM ai_api_connections WHERE id = $1 RETURNING 1) SELECT count(*) FROM d",
                                 int(cid))
    await _forget(m.id for m in mine)
    await load(s)
    return bool(n)


async def _forget(ids: Any) -> None:
    """Conversations held with removed models continue with the default one."""
    ids = list(ids)
    if ids:
        await db.pool().execute("UPDATE ai_chats SET model_id = NULL WHERE model_id = ANY($1::text[])", ids)


# ------------------------------------------------------------------ models ---
async def save_model(s: Settings, payload: dict[str, Any], mid: Any = None) -> Profile:
    v = clean_model(payload)
    pool = db.pool()
    first = not _models
    if mid is None:
        row = await pool.fetchrow(
            "INSERT INTO ai_api_models (name, connection_id, model, price_in, price_out, is_default) "
            "VALUES ($1, $2, $3, $4, $5, $6) RETURNING id", v["name"], int(v["connection_id"]), v["model"],
            v["price_in"], v["price_out"], first)
    else:
        row = await pool.fetchrow(
            "UPDATE ai_api_models SET name = $2, connection_id = $3, model = $4, price_in = $5, price_out = $6 "
            "WHERE id = $1 RETURNING id", int(mid), v["name"], int(v["connection_id"]), v["model"], v["price_in"], v["price_out"])
        if not row:
            raise LookupError("This model does not exist (any more).")
    await load(s)
    return get(s, str(row["id"]))


async def add_models(s: Settings, cid: Any, names: list[Any]) -> list[Profile]:
    """Several models of one connection at once (Load models): named like the model, no prices yet. Models the
    connection has already are left out."""
    cid = str(cid or "")
    if not any(c.id == cid for c in _conns):
        raise ValueError("Connection: pick the API connection the models go through")
    have = {m.model for m in _models if m.connection_id == cid}
    wanted = list(dict.fromkeys(str(n or "").strip() for n in names if str(n or "").strip()))
    new = [n for n in wanted if n not in have]
    if len(_models) + len(new) > MAX_MODELS:
        raise ValueError(f"At most {MAX_MODELS} models")
    ids = []
    for i, name in enumerate(new):
        ids.append(str(await db.pool().fetchval(
            "INSERT INTO ai_api_models (name, connection_id, model, is_default) VALUES ($1, $2, $3, $4) RETURNING id",
            name[:60], int(cid), name, not _models and i == 0)))
    await load(s)
    return [get(s, i) for i in ids]


async def delete_model(s: Settings, mid: Any) -> bool:
    mid = str(int(mid))
    row = next((m for m in _models if m.id == mid), None)
    if row is None:
        return False
    if row.is_default and len(_models) > 1:
        raise ValueError("This is the default model: make another model the default first.")
    await db.pool().execute("DELETE FROM ai_api_models WHERE id = $1", int(mid))
    await _forget([mid])
    await load(s)
    return True


async def make_default(s: Settings, mid: Any) -> None:
    """Make a model the default one (triage, reports and search then use it). Conversations that followed the
    default model keep the model they were held with."""
    new = get(s, mid)
    if new.is_default:
        return
    old = default(s)
    pool = db.pool()
    async with pool.acquire() as conn, conn.transaction():
        await conn.execute("UPDATE ai_api_models SET is_default = false WHERE is_default")
        await conn.execute("UPDATE ai_api_models SET is_default = true WHERE id = $1", int(new.id))
        if old.id != DEFAULT:
            await conn.execute("UPDATE ai_chats SET model_id = $1 WHERE model_id IS NULL OR model_id = 'default'", old.id)
    await load(s)


# ------------------------------------------------------------ the endpoint ---
async def available(base_url: str, api_key: str) -> list[str]:
    """The models an endpoint offers (``GET <address>/models``, OpenAI-compatible; Anthropic's own key header as a
    second try). ValueError with a readable reason when it cannot be read."""
    import httpx
    if not str(base_url or "").startswith(("http://", "https://")):
        raise ValueError("API base URL: must start with http:// or https://")
    url = base_url.rstrip("/") + "/models"
    tries = [{"Authorization": f"Bearer {api_key}"} if api_key else {}]
    if api_key:
        tries.append({"x-api-key": api_key, "anthropic-version": "2023-06-01"})
    last = ""
    async with httpx.AsyncClient(timeout=20) as client:
        for headers in tries:
            try:
                r = await client.get(url, headers=headers, params={"limit": 1000})
            except httpx.HTTPError as exc:
                raise ValueError(f"the endpoint could not be reached: {type(exc).__name__}: {exc}") from exc
            if r.status_code >= 400:
                last = f"HTTP {r.status_code}: {r.text[:200]}"
                continue
            try:
                data = r.json()
            except ValueError:
                last = "the answer is no model list (JSON)"
                continue
            items = (data.get("data") or data.get("models") or []) if isinstance(data, dict) else data
            names = [str(m.get("id") or m.get("name") or "").strip() if isinstance(m, dict) else str(m).strip()
                     for m in items if m] if isinstance(items, list) else []
            names = sorted({n for n in names if n})
            if names:
                return names
            last = "the endpoint lists no models"
    raise ValueError(f"No model list from {url} ({last}). Enter the model names by hand.")


async def test(p: Profile) -> dict[str, Any]:
    """One tiny request to a model (Test): {ok, reply, model} or {ok: False, error}. No network data is sent, so
    privacy mode has nothing to hide here. The answer's headers count for the usage limits."""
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
