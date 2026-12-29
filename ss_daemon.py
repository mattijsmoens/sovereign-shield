"""Compatibility entry point for the packaged localhost scanner.

Running this file uses the standard-library server. Existing ASGI launchers can
still import ss_daemon:app. Both entry points enforce the same request contract.
"""

import asyncio
import json
import os

from sovereign_shield.daemon import (
    MAX_BODY_BYTES, build_shield, decode_request, request_length, scan_request, start_server,
)


class _LocalApp:
    def __init__(self):
        self.shield = None

    def _initialize(self):
        if self.shield is None:
            self.shield = build_shield(os.environ)
        return self.shield

    async def __call__(self, scope, receive, send):
        if scope["type"] == "lifespan":
            while True:
                event = await receive()
                if event["type"] == "lifespan.startup":
                    try:
                        self._initialize()
                    except Exception:
                        await send({"type": "lifespan.startup.failed",
                                    "message": "Invalid scanner configuration"})
                        return
                    await send({"type": "lifespan.startup.complete"})
                elif event["type"] == "lifespan.shutdown":
                    if self.shield is not None:
                        self.shield.close()
                        self.shield = None
                    await send({"type": "lifespan.shutdown.complete"})
                    return
        if scope["type"] == "websocket":
            await send({"type": "websocket.close", "code": 1008})
            return
        if scope["type"] != "http":
            raise ValueError("Unsupported ASGI scope")

        async def reply(allowed, reason, status=200):
            data = json.dumps({"allowed": allowed, "reason": reason}).encode()
            await send({"type": "http.response.start", "status": status, "headers": [
                (b"content-type", b"application/json"), (b"cache-control", b"no-store"),
                (b"content-length", str(len(data)).encode()),
            ]})
            await send({"type": "http.response.body", "body": data})

        if scope["method"] != "POST" or scope["path"] != "/scan" or scope.get("query_string"):
            await reply(False, "Unknown endpoint", 404)
            return
        try:
            headers = scope.get("headers", [])
            size = request_length(
                [value.decode("ascii") for name, value in headers if name.lower() == b"content-length"],
                any(name.lower() == b"transfer-encoding" for name, _ in headers))
            if not 0 < size <= MAX_BODY_BYTES:
                await reply(False, "Invalid request size", 413)
                return
            body = bytearray()
            while True:
                event = await receive()
                if event["type"] == "http.disconnect":
                    return
                if event["type"] != "http.request":
                    raise ValueError
                fragment = event.get("body", b"")
                if len(body) + len(fragment) > size:
                    raise ValueError
                body.extend(fragment)
                if not event.get("more_body"):
                    break
            if len(body) != size:
                raise ValueError
            payload = decode_request(body)
        except (ValueError, RecursionError, OSError):
            await reply(False, "Invalid request", 400)
            return

        try:
            shield = self._initialize()
            allowed, reason = await asyncio.get_running_loop().run_in_executor(
                None, scan_request, payload, shield)
        except Exception:
            await reply(False, "Scan unavailable", 503)
            return
        await reply(allowed, reason)


app = _LocalApp()


if __name__ == "__main__":
    start_server()
