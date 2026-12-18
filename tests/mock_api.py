"""Local-only synthetic mock API for predictable unit and integration testing."""

from __future__ import annotations

import threading
import time
from typing import Any

from flask import Flask, jsonify, request
from werkzeug.serving import make_server

SYNTHETIC_TOKENS = {
    "token-user-a-synthetic": "101",
    "token-user-b-synthetic": "102",
}

SYNTHETIC_COOKIES = {
    "cookie-user-a-synthetic": "101",
    "cookie-user-b-synthetic": "102",
}

SYNTHETIC_PROFILES = {
    "101": {
        "userId": "101",
        "ownerId": "101",
        "username": "alice_synthetic",
        "email": "alice.synthetic@lab.local",
        "phone": "+1-555-0101",
        "accountBalance": "1250.00",
    },
    "102": {
        "userId": "102",
        "ownerId": "102",
        "username": "bob_synthetic",
        "email": "bob.synthetic@lab.local",
        "phone": "+1-555-0102",
        "accountBalance": "4800.00",
    },
}


def _resolve_authenticated_user_id() -> str | None:
    auth_header = request.headers.get("Authorization", "")
    if auth_header.lower().startswith("bearer "):
        token = auth_header.split(" ", 1)[1].strip()
        if token in SYNTHETIC_TOKENS:
            return SYNTHETIC_TOKENS[token]

    session_cookie = request.cookies.get("session")
    if session_cookie and session_cookie in SYNTHETIC_COOKIES:
        return SYNTHETIC_COOKIES[session_cookie]

    return None


def create_mock_api_app(enable_vulnerable_lab_endpoint: bool = True) -> Flask:
    """Create a local-only Flask mock API with secure and deliberately vulnerable test routes."""
    mock_app = Flask("local_mock_api")

    @mock_app.route("/api/public/health", methods=["GET"])
    def health():
        return jsonify({"status": "ok", "environment": "local_synthetic_lab"}), 200

    @mock_app.route("/api/auth-check", methods=["GET"])
    def auth_check():
        uid = _resolve_authenticated_user_id()
        if not uid:
            return jsonify({"error": "Authentication required"}), 401
        return jsonify({"authenticated": True, "userId": uid}), 200

    @mock_app.route("/api/secure/profile", methods=["GET"])
    def secure_profile_query():
        uid = _resolve_authenticated_user_id()
        if not uid:
            return jsonify({"error": "Authentication required"}), 401
        requested_id = request.args.get("userId", uid)
        if requested_id not in SYNTHETIC_PROFILES:
            return jsonify({"error": "Object not found"}), 404
        if requested_id != uid:
            return jsonify({"error": "Forbidden: ownership check enforced"}), 403
        return jsonify(SYNTHETIC_PROFILES[requested_id]), 200

    @mock_app.route("/api/secure/profile/<user_id>", methods=["GET"])
    def secure_profile_path(user_id: str):
        uid = _resolve_authenticated_user_id()
        if not uid:
            return jsonify({"error": "Authentication required"}), 401
        if user_id not in SYNTHETIC_PROFILES:
            return jsonify({"error": "Object not found"}), 404
        if user_id != uid:
            return jsonify({"error": "Forbidden: ownership check enforced"}), 403
        return jsonify(SYNTHETIC_PROFILES[user_id]), 200

    @mock_app.route("/api/vulnerable/profile", methods=["GET"])
    def vulnerable_profile_query():
        if not enable_vulnerable_lab_endpoint:
            return jsonify({"error": "Disabled outside local test environment"}), 404
        uid = _resolve_authenticated_user_id()
        if not uid:
            return jsonify({"error": "Authentication required"}), 401
        requested_id = request.args.get("userId", uid)
        if requested_id not in SYNTHETIC_PROFILES:
            return jsonify({"error": "Object not found"}), 404
        # Deliberately omits ownership check (requested_id != uid) for local lab verification
        return jsonify(SYNTHETIC_PROFILES[requested_id]), 200

    @mock_app.route("/api/echo", methods=["POST"])
    def echo_post():
        uid = _resolve_authenticated_user_id()
        body: Any = request.get_json(silent=True) or {}
        return jsonify(
            {
                "authenticated_user": uid,
                "custom_header": request.headers.get("X-Lab-Trace", ""),
                "received": body,
                "access_token": "synthetic-echo-secret-should-be-redacted",
            }
        ), 200

    @mock_app.route("/api/slow", methods=["GET"])
    def slow_endpoint():
        time.sleep(2.0)
        return jsonify({"status": "delayed"}), 200

    @mock_app.route("/api/rate-limited", methods=["GET"])
    def rate_limited():
        return jsonify({"error": "Too many requests"}), 429

    return mock_app


class LocalMockAPIServer:
    """Context manager running the synthetic mock API strictly on 127.0.0.1."""

    def __init__(self, enable_vulnerable_lab_endpoint: bool = True) -> None:
        self.app = create_mock_api_app(enable_vulnerable_lab_endpoint=enable_vulnerable_lab_endpoint)
        self.server = make_server("127.0.0.1", 0, self.app)
        self.port = self.server.server_port
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self) -> "LocalMockAPIServer":
        self._thread.start()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.server.shutdown()
        self._thread.join(timeout=3)
        self.server.server_close()


if __name__ == "__main__":
    print("Starting local-only synthetic mock API on http://127.0.0.1:5001")
    print("WARNING: Deliberately vulnerable route (/api/vulnerable/profile) is for local lab testing only.")
    app = create_mock_api_app(enable_vulnerable_lab_endpoint=True)
    app.run(host="127.0.0.1", port=5001, debug=False)
