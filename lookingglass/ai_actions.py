"""Actions the AI analyst may PROPOSE in a conversation (Settings › AI analyst › "Let the AI propose actions").

The analyst never changes anything itself. Its ``propose_action`` tool only checks the proposal and stores it in the
conversation; the AI Analyst page shows it as a card with **Approve** and **Dismiss**. Only your click on Approve
runs it - as you, through the same code as the buttons on the Alerts / Blocked addresses / Snooze pages (same safety
checks: never-block list, your own address, internal addresses …) - and it lands in the audit log.

Which actions may be proposed is a setting (block, snooze, mute filter, close alert, change severity).

Privacy mode: the model only ever sees pseudonyms. Its proposal is translated back to the real addresses and names
on this side before it is checked and shown, so the card always shows (and Approve always acts on) the real thing.
"""
from __future__ import annotations

import ipaddress
import json
import re
from datetime import datetime, timezone
from typing import Any

from . import alert_filters as af
from . import db
from .config import Settings

SEVERITIES = ("info", "low", "medium", "high", "critical")

# setting name -> (tool name, what it does - shown to the model)
ACTIONS: dict[str, tuple[str, str]] = {
    "block": ("block", "Block an address in the firewall (and the other places of Settings › Blocking), or - with "
                       "quarantine=true - quarantine an internal device. params: ip, hours (0 = until removed), "
                       "quarantine (optional)"),
    "snooze": ("snooze", "Silence alerts for a while. params: minutes, rules (list of rule names, optional), "
                         "networks (addresses / CIDR, optional), name"),
    "mute filter": ("mute_filter", "A permanent alert filter that stops matching alerts (or lowers them with "
                                   "set_severity). params: name, rules (list), networks (optional), contains "
                                   "(text in the alert, optional), set_severity (optional: lower instead of stop)"),
    "close alert": ("close_alert", "Close alerts. params: alert_ids (list), reason (resolved or false_positive)"),
    "change severity": ("change_severity", "Re-rate alerts. params: alert_ids (list), severity"),
}
BY_TOOL = {tool: name for name, (tool, _) in ACTIONS.items()}


def allowed(s: Settings) -> list[str]:
    """The tool names of the actions that may be proposed."""
    if not s.ai_actions:
        return []
    wanted = {p.strip().lower() for p in re.split(r"[,;\n]+", str(s.ai_actions_allowed or "")) if p.strip()}
    return [tool for name, (tool, _) in ACTIONS.items() if name in wanted]


def tool(s: Settings) -> dict[str, Any] | None:
    names = allowed(s)
    if not names:
        return None
    lines = "\n".join(f"- {t}: {ACTIONS[BY_TOOL[t]][1]}" for t in names)
    return {"type": "function", "function": {
        "name": "propose_action",
        "description": "Propose ONE action to the user. Nothing is executed: the user sees a card and decides with "
                       "Approve or Dismiss. Use it only when your investigation supports the action, and explain why "
                       "in 'reason'. Actions:\n" + lines,
        "parameters": {"type": "object", "properties": {
            "action": {"type": "string", "enum": names},
            "params": {"type": "object", "description": "The parameters of that action, as listed"},
            "reason": {"type": "string", "description": "Why, in one or two sentences - the user reads this on the card"}},
            "required": ["action", "params", "reason"]}}}


def prompt_note(s: Settings) -> str:
    if not allowed(s):
        return ""
    return ("\n\nYou cannot change anything yourself. When an action is clearly warranted you may call propose_action: "
            "the user then gets a card with Approve / Dismiss. A proposal is not done until the tool history says "
            "'approved'; never say you blocked, closed or muted something. Propose sparingly - one well-argued action "
            "beats five. A proposal never replaces your answer: the card shows only a one-line summary and reason, so "
            "your final answer must still be the complete analysis you would give without it (what happened, the "
            "evidence, whether it is a real threat, the impact, what the user should do), ending with a pointer to the "
            "proposed action.")


def _ids(value: Any) -> list[int]:
    if not isinstance(value, list):
        value = [value]
    try:
        out = [int(v) for v in value][:500]
    except (TypeError, ValueError) as exc:
        raise ValueError("alert_ids must be alert numbers") from exc
    if not out:
        raise ValueError("alert_ids is empty")
    return out


def _list(value: Any) -> list[str]:
    if value in (None, ""):
        return []
    if isinstance(value, str):
        value = re.split(r"[,;\n]+", value)
    return [str(v).strip() for v in value if str(v).strip()]


def validate(s: Settings, action: str, params: dict[str, Any]) -> tuple[dict[str, Any], str]:
    """Clean parameters and a one-line summary for the card; ValueError with a readable reason when it cannot be
    proposed. Pure checks only - the real safety checks run again when it is executed."""
    if action not in allowed(s):
        raise ValueError(f"'{action}' may not be proposed (Settings › AI analyst › Actions it may propose)")
    p = params if isinstance(params, dict) else {}
    if action == "block":
        from . import blocking
        ip = blocking.normalise(p.get("ip"))
        try:
            hours = float(p.get("hours") if p.get("hours") not in (None, "") else s.block_hours)
        except (TypeError, ValueError) as exc:
            raise ValueError("hours must be a number") from exc
        if not 0 <= hours <= 8760:
            raise ValueError("hours: 0 (until removed) to 8760")
        quarantine = bool(p.get("quarantine"))
        blocking.check(s, ip, None, allow_internal=True)
        if quarantine and not blocking.uses_alias(s, "quarantine"):
            raise ValueError("quarantine is not set up (Settings › Blocking)")
        if not quarantine and not blocking.configured(s):
            raise ValueError("blocking is not set up (Settings › Blocking)")
        how = "until removed" if not hours else f"for {hours:g} hour(s)"
        return ({"ip": ip, "hours": hours, "quarantine": quarantine},
                f"{'Quarantine' if quarantine else 'Block'} {ip} {how}")
    if action == "snooze":
        from . import snooze
        v = snooze.clean({"minutes": p.get("minutes"), "rules": _list(p.get("rules")),
                          "networks": ", ".join(_list(p.get("networks"))), "name": p.get("name") or "Proposed by the AI analyst"})
        if not v["rules"] and not v["networks"]:
            raise ValueError("a snooze needs rules and/or networks - silencing everything is not proposed")
        minutes = int(p.get("minutes"))
        what = " / ".join(x for x in (", ".join(v["rules"]), v["networks"]) if x)
        return ({"minutes": minutes, "rules": v["rules"], "networks": v["networks"] or "", "name": v["name"]},
                f"Snooze {what} for {minutes} minute(s)")
    if action == "mute_filter":
        lower = p.get("set_severity") or None
        f = af.clean({"name": p.get("name") or "Proposed by the AI analyst", "rules": _list(p.get("rules")),
                      "networks": ", ".join(_list(p.get("networks"))), "contains": p.get("contains") or "",
                      "action": "severity" if lower else "suppress", "set_severity": lower})
        if not f["rules"]:
            raise ValueError("a filter needs at least one rule name - a filter on an address alone would hide every alert about it")
        unknown = [r for r in f["rules"] if r not in af.RULE_NAMES]
        if unknown:
            raise ValueError(f"unknown rule {', '.join(unknown)}")
        cond = " and ".join(x for x in (f"rule {', '.join(f['rules'])}", f["networks"] and f"address {f['networks']}",
                                        f["contains"] and f"text '{f['contains']}'") if x)
        return (f, f"{'Lower to ' + lower if lower else 'Stop'} alerts with {cond} (permanent filter)")
    if action == "close_alert":
        ids = _ids(p.get("alert_ids"))
        reason = p.get("reason") or "resolved"
        if reason not in ("resolved", "false_positive"):
            raise ValueError("reason: resolved or false_positive")
        return ({"alert_ids": ids, "reason": reason},
                f"Close alert(s) {', '.join('#' + str(i) for i in ids[:10])}{' …' if len(ids) > 10 else ''} as {reason.replace('_', ' ')}")
    if action == "change_severity":
        ids = _ids(p.get("alert_ids"))
        if p.get("severity") not in SEVERITIES:
            raise ValueError("severity: info, low, medium, high or critical")
        return ({"alert_ids": ids, "severity": p["severity"]},
                f"Set alert(s) {', '.join('#' + str(i) for i in ids[:10])}{' …' if len(ids) > 10 else ''} to {p['severity']}")
    raise ValueError(f"unknown action {action}")


async def propose(s: Settings, args: dict[str, Any], allowed: bool = True) -> str:  # noqa: A002
    """The propose_action tool: the tool result that goes into the conversation (and back to the model)."""
    if not allowed:
        return json.dumps({"error": "actions cannot be proposed here"})
    action = str(args.get("action") or "")
    try:
        params, summary = validate(s, action, args.get("params") or {})
    except (ValueError, ipaddress.AddressValueError) as exc:
        return json.dumps({"error": f"not proposed: {exc}"})
    return json.dumps({"proposal": {"action": action, "params": params, "summary": summary,
                                    "reason": str(args.get("reason") or "")[:600]},
                       "status": "pending",
                       "note": "Shown to the user as a card with Approve / Dismiss. Nothing has been done yet. "
                               "The card holds only the summary and reason: now give your complete answer (findings, "
                               "evidence, impact, recommendations) as you would without the card."},
                      default=str)


def _note(text: str, reason: str) -> str:
    """``text`` plus the analyst's own reason for the proposal, when it gave one."""
    reason = " ".join(str(reason or "").split())[:600]
    return f"{text} Reason: {reason}" if reason else text


async def execute(s: Settings, action: str, params: dict[str, Any], user: str | None, client_ip: str | None,
                  reason: str = "") -> dict[str, Any]:
    """Run an approved proposal as ``user``. ``reason`` is the analyst's explanation from the card: it goes into the
    alert comment / block reason. Raises ValueError (incl. blocking.BlockError) with the reason it failed."""
    params, _ = validate(s, action, params)  # the settings may have changed since it was proposed
    pool = db.pool()
    if action == "block":
        from . import blocking
        b = await blocking.create(s, params["ip"], params["hours"],
                                  _note("Approved proposal of the AI analyst.", reason), by=user,
                                  client_ip=client_ip, allow_internal=True,
                                  kind="quarantine" if params["quarantine"] else "block")
        return {"block": b["id"], "ip": b["ip"], "kind": b["kind"], "expires_at": b["expires_at"]}
    if action == "snooze":
        from . import snooze
        v = snooze.clean({"minutes": params["minutes"], "rules": params["rules"], "networks": params["networks"],
                          "name": params["name"]})
        sid = await pool.fetchval(
            "INSERT INTO snoozes (created_by, name, starts_at, ends_at, networks, rules) VALUES ($1, $2, $3, $4, $5, $6) "
            "RETURNING id", user, v["name"], v["starts_at"], v["ends_at"], v["networks"], v["rules"])
        snooze.invalidate()
        return {"snooze": sid, "until": v["ends_at"].isoformat()}
    if action == "mute_filter":
        fid = await pool.fetchval(
            "INSERT INTO alert_filters (name, enabled, max_severity, rules, contains, networks, action, match_mode, text_mode, "
            "set_severity, src_ports, dst_ports, tags) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13) "
            "RETURNING id", *params.values())
        af.invalidate()
        return {"filter": fid}
    if action == "close_alert":
        async with pool.acquire() as conn, conn.transaction():
            n = await conn.fetch("UPDATE alerts SET status = 'closed', close_reason = $2 WHERE id = ANY($1::bigint[]) "
                                 "AND status <> 'closed' RETURNING id", params["alert_ids"], params["reason"])
            await conn.execute("INSERT INTO alert_comments (alert_id, author, body) SELECT unnest($1::bigint[]), $2, $3",
                               [r["id"] for r in n], user or "user",
                               _note(f"Closed as {params['reason'].replace('_', ' ')} on a proposal of the AI analyst.", reason))
        return {"closed": len(n)}
    if action == "change_severity":
        async with pool.acquire() as conn, conn.transaction():
            n = await conn.fetch(
                "UPDATE alerts SET data = jsonb_set(coalesce(data, '{}'::jsonb), '{severity_override}', jsonb_build_object("
                "'from', coalesce(data->'severity_override'->>'from', severity), 'to', $2::text, 'by', $3::text)), severity = $2 "
                "WHERE id = ANY($1::bigint[]) AND severity <> $2 RETURNING id", params["alert_ids"], params["severity"],
                user or "user")
            await conn.execute("INSERT INTO alert_comments (alert_id, author, body) SELECT unnest($1::bigint[]), $2, $3",
                               [r["id"] for r in n], user or "user",
                               _note(f"Severity set to {params['severity']} on a proposal of the AI analyst.", reason))
        return {"updated": len(n)}
    raise ValueError(f"unknown action {action}")


def find(messages: list[dict[str, Any]], call_id: str) -> tuple[int, dict[str, Any]] | None:
    """The stored proposal of a tool call in a conversation: (index of its tool message, its content)."""
    for i, m in enumerate(messages):
        if m.get("role") == "tool" and m.get("tool_call_id") == call_id:
            try:
                body = json.loads(m.get("content") or "")
            except ValueError:
                return None
            return (i, body) if isinstance(body, dict) and isinstance(body.get("proposal"), dict) else None
    return None


async def decide(s: Settings, chat_id: int, call_id: str, approve: bool, user: str | None, client_ip: str | None) -> dict[str, Any]:
    """Approve (run) or dismiss a pending proposal; the outcome is written into the conversation, so the analyst
    knows it with the next question."""
    pool = db.pool()
    row = await pool.fetchrow("SELECT messages FROM ai_chats WHERE id = $1", chat_id)
    if not row:
        raise LookupError("This conversation does not exist (any more).")
    messages = list(row["messages"]) if isinstance(row["messages"], list) else []
    hit = find(messages, call_id)
    if not hit:
        raise LookupError("This proposal does not exist (any more).")
    idx, body = hit
    if body.get("status") != "pending":
        raise ValueError(f"This proposal was already {body.get('status')}.")
    stamp = datetime.now(timezone.utc).isoformat()
    if approve:
        try:
            result = await execute(s, body["proposal"]["action"], body["proposal"]["params"], user, client_ip,
                                   body["proposal"].get("reason") or "")
            body.update(status="approved", result=db.jsonable(result), by=user, at=stamp,
                        note="The user approved it and it was carried out.")
        except (ValueError, LookupError) as exc:
            body.update(status="failed", error=str(exc)[:500], by=user, at=stamp,
                        note="The user approved it but it could not be carried out.")
    else:
        body.update(status="dismissed", by=user, at=stamp, note="The user dismissed it: nothing was done.")
    messages[idx] = {**messages[idx], "content": json.dumps(body, default=str)}
    await pool.execute("UPDATE ai_chats SET messages = $2 WHERE id = $1", chat_id, messages)
    return body
