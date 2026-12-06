"""Security headers on every answer of the web UI.

Everything the pages use is served by Looking Glass itself (no CDN), so the browser is told to load and contact
nothing else: text that ends up in a page after all (an AI answer that was talked into it by a log line, a missed
escape) then cannot fetch a picture from, or send data to, another server, and no other site can show Looking Glass
in a frame. Inline scripts and styles stay allowed: the templates are built that way.
"""
from __future__ import annotations

import logging

log = logging.getLogger(__name__)

# address -> a reverse proxy that sent X-Forwarded-For but is not on FORWARDED_ALLOW_IPS (Setup & status names it)
UNTRUSTED_PROXIES: dict[str, bool] = {}

CSP = ("default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
       "img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; "
       "form-action 'self'; base-uri 'none'; object-src 'none'")
HEADERS = ((b"content-security-policy", CSP.encode()), (b"x-content-type-options", b"nosniff"),
           (b"x-frame-options", b"DENY"), (b"referrer-policy", b"same-origin"))


class SecurityHeaders:
    """ASGI middleware: adds the headers an answer does not set itself (/brand/ has a stricter policy of its own)."""

    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        for k, v in scope.get("headers") or ():
            if k == b"x-forwarded-for":
                # a trusted proxy's header was applied by the web server already: the client then is one of the
                # addresses in it. Otherwise the sender is a proxy (or somebody pretending) that is not believed.
                peer = (scope.get("client") or ("?",))[0]
                if peer not in [p.strip() for p in v.decode("latin-1").split(",")] and peer not in UNTRUSTED_PROXIES \
                        and len(UNTRUSTED_PROXIES) < 20:
                    UNTRUSTED_PROXIES[peer] = True
                    log.warning("requests arrive through a reverse proxy at %s that is not trusted: every visitor is "
                                "seen as %s. If that is your proxy (SWAG), set FORWARDED_ALLOW_IPS=%s in the "
                                "environment of the Looking Glass container and restart it.", peer, peer, peer)
                break

        async def add(message) -> None:
            if message["type"] == "http.response.start":
                headers = list(message.get("headers") or [])
                have = {k.lower() for k, _ in headers}
                headers += [(k, v) for k, v in HEADERS if k not in have]
                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, add)
