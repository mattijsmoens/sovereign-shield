"""Both local server entry points must enforce the same scanner contract."""
import asyncio
from email.message import Message
from io import BytesIO
import json
from types import SimpleNamespace

import pytest

import ss_daemon
from sovereign_shield.daemon import SecurityHandler, build_shield, scan_request


def standard(body, shield, headers):
    handler = object.__new__(SecurityHandler)
    handler.headers = Message()
    for name, value in headers:
        handler.headers[name.decode()] = value.decode()
    handler.rfile = BytesIO(body)
    handler.path = "/scan"
    handler.server = SimpleNamespace(shield=shield)
    received = []
    handler._respond = lambda allowed, reason, status=200: received.append((allowed, reason, status))
    handler.do_POST()
    return received[0]


async def asgi(body, shield, headers):
    app = ss_daemon._LocalApp()
    app.shield = shield
    requests = iter([
        {"type": "http.request", "body": body[:4], "more_body": True},
        {"type": "http.request", "body": body[4:]},
    ])
    sent = []

    async def receive():
        return next(requests)

    async def send(message):
        sent.append(message)

    await app({"type": "http", "path": "/scan", "method": "POST", "headers": headers},
              receive, send)
    decision = json.loads(sent[1]["body"])
    return decision["allowed"], decision["reason"], sent[0]["status"]


@pytest.mark.parametrize("body,allowed,status", [
    (b'{"input":"Good morning"}', True, 200),
    (b'{"tool_name":"Bash","input":{"command":"fixture"}}', False, 200),
    (b'{"tool_name":"fs_read","input":{}}', False, 200),
    (b'{"tool_name":"fs_delete","input":{"path":"memo.txt"}}', False, 200),
    (b'{"input":true}', False, 200),
    (b'{"input":"one","input":"two"}', False, 400),
    (b'{"input":{"value":NaN}}', False, 400),
    (b'{', False, 400),
])
def test_local_servers_agree(body, allowed, status):
    shield = build_shield({})
    try:
        headers = [(b"content-length", str(len(body)).encode())]
        expected = standard(body, shield, headers)
        assert expected[0] is allowed and expected[-1] == status
        assert asyncio.run(asgi(body, shield, headers)) == expected
    finally:
        shield.close()


def test_length_must_be_unambiguous():
    body = b'{"input":"Good morning"}'
    size = (b"content-length", str(len(body)).encode())
    for headers in ([], [size, size], [size, (b"transfer-encoding", b"chunked")],
                    [(b"content-length", b"1_0")]):
        assert standard(body, None, headers)[-1] == 400
        assert asyncio.run(asgi(body, None, headers))[-1] == 400


def test_bad_scan_and_unusable_configuration_do_not_allow():
    shield = SimpleNamespace(scan=lambda _: {"allowed": "false"})
    assert not scan_request({"input": "test"}, shield)[0]
    with pytest.raises(ValueError):
        build_shield({"VETO_PROVIDER": "ollama", "OLLAMA_MODEL": "  "})


def test_legacy_asgi_startup_rejects_missing_model_configuration(monkeypatch):
    monkeypatch.setenv("VETO_PROVIDER", "openai")
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    sent = []

    async def receive():
        return {"type": "lifespan.startup"}

    async def send(message):
        sent.append(message)

    asyncio.run(ss_daemon._LocalApp()({"type": "lifespan"}, receive, send))
    assert sent[0]["type"] == "lifespan.startup.failed"
