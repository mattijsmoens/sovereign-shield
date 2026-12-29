"""
SovereignShield OpenClaw Daemon
===============================
A lightweight HTTP server that exposes SovereignShield's deterministic
InputFilter, CoreSafety, and optional VetoShield LLM semantic checks 
to the Node.js OpenClaw plugin via localhost.
"""

import json
import logging
import os
from http.server import HTTPServer, BaseHTTPRequestHandler

from sovereign_shield.core_safety import CoreSafety
from sovereign_shield.veto import VetoShield
from sovereign_shield.providers.openai_provider import OpenAIProvider
from sovereign_shield.providers.gemini import GeminiProvider
from sovereign_shield.providers.ollama import OllamaProvider

logger = logging.getLogger("ss_daemon")
MAX_BODY_BYTES = 1_000_000


def build_shield(env):
    """Refuse an incomplete provider configuration before accepting traffic."""
    name = env.get("VETO_PROVIDER", "").strip().lower()
    provider = None
    if name in {"openai", "gemini"}:
        key = env.get(name.upper() + "_API_KEY", "").strip()
        if not key:
            raise ValueError(f"{name} requires its API key")
        provider = (OpenAIProvider if name == "openai" else GeminiProvider)(api_key=key)
    elif name == "ollama":
        provider = OllamaProvider(model=env.get("OLLAMA_MODEL", "llama3"))
    elif name:
        raise ValueError("VETO_PROVIDER must be openai, gemini, ollama or empty")
    return VetoShield(provider=provider, db_path=env.get("SOVEREIGN_SHIELD_DB") or None)


def _unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON field")
        result[key] = value
    return result


def scan_request(payload, shield):
    """Return a decision about the request. This daemon never executes tools."""
    if not isinstance(payload, dict) or not isinstance(payload.get("input"), (str, dict, list)):
        return False, "Expected an input field containing text or JSON arguments"
    tool = payload.get("tool_name", "")
    if not isinstance(tool, str):
        return False, "Expected a text tool name"
    tool = tool.strip().lower()
    args = payload["input"]
    text = args if isinstance(args, str) else json.dumps(args, ensure_ascii=False)
    if isinstance(args, str) and args.lstrip().startswith("{"):
        try:
            args = json.loads(args, object_pairs_hook=_unique_fields)
        except ValueError:
            if tool:
                return False, "Malformed tool arguments"

    action = {
        "bash": "SHELL_EXEC", "system.run": "SHELL_EXEC", "exec": "SHELL_EXEC",
        "shell_exec": "SHELL_EXEC", "fs_write": "WRITE_FILE", "write_file": "WRITE_FILE",
        "fs_read": "READ_FILE", "read_file": "READ_FILE",
        "fs_delete": "DELETE_FILE", "delete_file": "DELETE_FILE", "browse": "BROWSE",
    }.get(tool)
    if action:
        value = text
        if action in ("WRITE_FILE", "READ_FILE", "BROWSE"):
            key = "url" if action == "BROWSE" else "path"
            value = args.get(key) if isinstance(args, dict) else args
            if not isinstance(value, str) or not value.strip():
                return False, f"Expected a non-empty {key}"
        allowed, reason = CoreSafety.audit_action(action, value)
        if not allowed:
            return False, f"CoreSafety blocked this action. {reason}"

    decision = shield.scan(text)
    if not decision["allowed"]:
        return False, decision["reason"]
    return True, "Checked input and mapped action" if action else "Checked input only"


class SecurityHandler(BaseHTTPRequestHandler):
    timeout = 10

    def do_POST(self):
        if self.path != "/scan":
            self._respond(False, "Unknown endpoint", 404)
            return
        try:
            lengths = self.headers.get_all("Content-Length", [])
            if len(lengths) != 1 or self.headers.get("Transfer-Encoding"):
                raise ValueError
            size = int(lengths[0])
            if not 0 < size <= MAX_BODY_BYTES:
                self._respond(False, "Invalid request size", 413)
                return
            body = self.rfile.read(size)
            if len(body) != size:
                raise ValueError
            payload = json.loads(body.decode("utf-8"), object_pairs_hook=_unique_fields)
        except (ValueError, RecursionError, OSError):
            self._respond(False, "Invalid request", 400)
            return

        try:
            allowed, reason = scan_request(payload, self.server.shield)
        except Exception as exc:
            logger.error("Scan unavailable (%s)", type(exc).__name__)
            self._respond(False, "Scan unavailable", 503)
            return
        self._respond(allowed, reason)

    def _respond(self, allowed: bool, reason: str, status=200):
        data = json.dumps({"allowed": allowed, "reason": reason}).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, format, *args):
        pass


def start_server(port=8765):
    logging.basicConfig(level=logging.INFO)
    shield = build_shield(os.environ)
    try:
        with HTTPServer(("127.0.0.1", port), SecurityHandler) as server:
            server.shield = shield
            logger.info("Local scanner on 127.0.0.1:%s. Model review enabled: %s",
                        port, bool(shield.providers))
            server.serve_forever()
    except KeyboardInterrupt:
        logger.info("Stopping the local scanner.")
    finally:
        shield.close()


if __name__ == "__main__":
    start_server()
