"""
webhook_server.py - Minimal zero-dependency HTTP webhook receiver for Wazuh 5.0 / Shuffle SOAR.

Starts on 127.0.0.1:8080 by default (bind behind a reverse proxy or firewall in production).
Accepts POST /webhook/wazuh with a Wazuh JSON alert and returns the hardened TriageDecision JSON.
"""

from __future__ import annotations

import hmac
import json
import os
import urllib.parse
from dataclasses import asdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from audit_store import get_recent_decisions, record_decision
from ioc_enricher import load_env_file
from triage_engine import triage_alert


class TriageWebhookHandler(BaseHTTPRequestHandler):
    def _send_json(self, code: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _is_authorized(self) -> bool:
        expected = os.getenv("TRIAGE_WEBHOOK_TOKEN", "").strip()
        if not expected:
            return True
        auth_header = self.headers.get("Authorization", "")
        bearer_token = auth_header[7:].strip() if auth_header.startswith("Bearer ") else ""
        api_key = self.headers.get("X-API-Key", "").strip()
        candidate = bearer_token or api_key
        return bool(candidate) and hmac.compare_digest(candidate, expected)

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/health":
            self._send_json(200, {"status": "ok", "service": "ai-soc-triage-engine"})
            return
        if parsed.path == "/decisions":
            if not self._is_authorized():
                self._send_json(401, {"error": "unauthorized"})
                return
            params = urllib.parse.parse_qs(parsed.query)
            try:
                limit = int(params.get("limit", ["25"])[0])
            except ValueError:
                limit = 25
            decisions = get_recent_decisions(limit=limit)
            self._send_json(200, {"count": len(decisions), "decisions": decisions})
            return
        self._send_json(404, {"error": "not_found"})

    def do_POST(self) -> None:
        path = urllib.parse.urlparse(self.path).path
        if path != "/webhook/wazuh":
            self._send_json(404, {"error": "not_found"})
            return
        if not self._is_authorized():
            self._send_json(401, {"error": "unauthorized"})
            return
        try:
            content_len = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(400, {"error": "invalid_content_length"})
            return
        if content_len <= 0 or content_len > 1_048_576:
            self._send_json(400, {"error": "invalid_payload_size"})
            return
        try:
            raw_alert = json.loads(self.rfile.read(content_len).decode("utf-8"))
            if not isinstance(raw_alert, dict):
                raise ValueError("Alert payload must be a JSON object")
        except Exception as exc:
            self._send_json(400, {"error": f"invalid_json: {exc}"})
            return

        try:
            decision = triage_alert(raw_alert)
            payload = asdict(decision)
            record_decision(payload)
        except Exception as exc:
            self._send_json(500, {"error": f"triage_failed: {exc}"})
            return
        self._send_json(200, payload)

    def log_message(self, format: str, *args: Any) -> None:
        print(f"[webhook] {self.address_string()} - {format % args}")


def main() -> None:
    load_env_file()
    host = os.getenv("TRIAGE_HOST", "127.0.0.1")
    port = int(os.getenv("TRIAGE_PORT", "8080"))
    server = ThreadingHTTPServer((host, port), TriageWebhookHandler)
    print(f"AI SOC Triage webhook listening on http://{host}:{port}/webhook/wazuh")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down cleanly.")
        server.server_close()


if __name__ == "__main__":
    main()
