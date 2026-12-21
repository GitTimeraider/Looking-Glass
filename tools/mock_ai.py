#!/usr/bin/env python3
"""Fake OpenAI-compatible AI endpoint for testing the AI analyst / reports.

    python tools/mock_ai.py [port] [mode] [limits]     # base URL http://127.0.0.1:<port>/v1

mode "gateway" (default): like a gateway with a short timeout - normal requests get 504, streamed ones work.
mode "down": every request gets 504.  mode "ok": everything works.
The first call asks for a tool (sql_query), the next one answers.
limits (optional): the usage-limit headers a provider sends with every answer (Tools › AI Analyst › Usage & cost) -
"claude" (a Claude subscription's 5-hour / weekly window), "codex" (a ChatGPT subscription through Codex) or
"openai" (an OpenAI API key's per-minute rate limits).
"""
from __future__ import annotations

import json
import sys
import time

import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse

MODE = sys.argv[2] if len(sys.argv) > 2 else "gateway"
LIMITS = sys.argv[3] if len(sys.argv) > 3 else ""
_calls = 0


def limit_headers() -> dict[str, str]:
    global _calls
    _calls += 1
    now = int(time.time())
    if LIMITS == "claude":
        return {"anthropic-ratelimit-unified-5h-utilization": f"{min(1, 0.31 + _calls / 100):.2f}",
                "anthropic-ratelimit-unified-5h-reset": str(now + 7200),
                "anthropic-ratelimit-unified-7d-utilization": "0.12", "anthropic-ratelimit-unified-7d-reset": str(now + 4 * 86400)}
    if LIMITS == "codex":
        return {"x-codex-primary-used-percent": str(min(100, 22 + _calls)), "x-codex-primary-window-minutes": "300",
                "x-codex-primary-reset-after-seconds": "9000", "x-codex-secondary-used-percent": "47",
                "x-codex-secondary-window-minutes": "10080", "x-codex-secondary-reset-after-seconds": str(3 * 86400)}
    if LIMITS == "openai":
        return {"x-ratelimit-limit-requests": "500", "x-ratelimit-remaining-requests": str(500 - _calls),
                "x-ratelimit-reset-requests": "120ms", "x-ratelimit-limit-tokens": "30000",
                "x-ratelimit-remaining-tokens": "21400", "x-ratelimit-reset-tokens": "45s"}
    return {}
app = FastAPI()
# a realistic answer (the IPs / names are the ones tools/simulate.py and the mocks produce)
SAMPLE_ANSWER = """## Executive summary
One internal device needs attention now: **192.168.1.33 (office laptop)** shows several independent signs of an
infection. The rest is the usual internet background noise, all blocked.

## Findings
| Severity | Finding | Evidence |
|---|---|---|
| **Critical** | 192.168.1.33 talks to command & control | Allowed connection to 185.100.87.41:9001 (Tor), IDS: *ET MALWARE Cobalt Strike Beacon Observed* |
| **High** | DNS tunneling from 192.168.1.21 | 800 unique subdomains of *exfil-example.net* in 10 minutes |
| **High** | Password guessed on the firewall | 7 failed logins for `root` from 192.168.1.66, then a successful one |
| Low | Port scans from the internet | 203.0.113.5 tried 120 ports - all blocked |

## Recommended actions
1. **Isolate 192.168.1.33**: UniFi Network › Client Devices › *Office laptop* › Block, then scan or reinstall it.
2. Check 192.168.1.21 for the program that queries *exfil-example.net*.
3. Change the `root` password of the firewall and find out who logged in from 192.168.1.66.
"""
GATEWAY_504 = "<html><head><title>504 Gateway Time-out</title></head><body><h1>504 Gateway Time-out</h1>nginx</body></html>"


@app.get("/v1/models")
async def models():
    """The model list (Settings › AI analyst › Models › Load models)."""
    names = {"openai": ["gpt-5", "gpt-5-mini", "gpt-5-nano", "o4-mini"], "codex": ["gpt-5-codex", "gpt-5"]}.get(
        LIMITS, ["claude-opus-5-5", "claude-sonnet-5-5", "claude-haiku-5-5"])
    return {"object": "list", "data": [{"id": n, "object": "model"} for n in names]}


@app.post("/v1/chat/completions")
async def chat(request: Request):
    body = await request.json()
    stream = bool(body.get("stream"))
    if MODE == "down" or (MODE == "gateway" and not stream):
        return HTMLResponse(GATEWAY_504, status_code=504)
    used_tool = any(m.get("role") == "tool" for m in body["messages"])
    if not used_tool and body.get("tools"):
        msg = {"role": "assistant", "content": "", "tool_calls": [{"id": "c1", "type": "function", "function": {
            "name": "sql_query", "arguments": json.dumps({"query": "SELECT count(*) FROM events"})}}]}
    else:
        msg = {"role": "assistant", "content": SAMPLE_ANSWER}
    if not stream:
        return JSONResponse({"choices": [{"message": msg}]}, headers=limit_headers())

    async def events():
        if msg.get("tool_calls"):
            tc = msg["tool_calls"][0]
            args = tc["function"]["arguments"]
            yield f"data: {json.dumps({'choices': [{'delta': {'tool_calls': [{'index': 0, 'id': 'c1', 'function': {'name': 'sql_query', 'arguments': args[:10]}}]}}]})}\n\n"
            yield f"data: {json.dumps({'choices': [{'delta': {'tool_calls': [{'index': 0, 'function': {'arguments': args[10:]}}]}}]})}\n\n"
        else:
            for word in msg["content"].split(" "):
                yield f"data: {json.dumps({'choices': [{'delta': {'content': word + ' '}}]})}\n\n"
        yield "data: [DONE]\n\n"
    return StreamingResponse(events(), media_type="text/event-stream", headers=limit_headers())


if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=int(sys.argv[1]) if len(sys.argv) > 1 else 18700, log_level="warning")
