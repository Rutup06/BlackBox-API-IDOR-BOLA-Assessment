"""Downloadable Postman Collection v2.1 JSON generator with synthetic test cases."""

from __future__ import annotations

import json
import uuid
from typing import Any
from urllib.parse import urlparse

from database.models import Endpoint, Target, db
from modules.security_utils import SENSITIVE_HEADER_NAMES, redact_sensitive_text


def _build_postman_url(full_url: str, param_name: str, obj_id_expr: str, is_path_param: bool) -> dict[str, Any]:
    """Build a Postman v2.1 URL object using {{baseUrl}} variable and synthetic IDs."""
    parsed = urlparse(full_url)
    raw_path = parsed.path.lstrip("/")
    if is_path_param:
        raw_path = raw_path.replace(f"{{{param_name}}}", obj_id_expr)

    path_segments = [seg for seg in raw_path.split("/") if seg]
    query_items = []
    if not is_path_param and param_name:
        query_items.append({"key": param_name, "value": obj_id_expr})

    raw_str = f"{{{{baseUrl}}}}/{'/'.join(path_segments)}"
    if query_items:
        q_part = "&".join(f"{q['key']}={q['value']}" for q in query_items)
        raw_str = f"{raw_str}?{q_part}"

    url_obj: dict[str, Any] = {
        "raw": raw_str,
        "host": ["{{baseUrl}}"],
        "path": path_segments,
    }
    if query_items:
        url_obj["query"] = query_items
    return url_obj


def _safe_postman_headers(endpoint: Endpoint | None) -> list[dict[str, str]]:
    headers = [{"key": "Accept", "value": "application/json"}]
    if endpoint is None:
        return headers
    try:
        raw = json.loads(endpoint.headers_json or "{}")
    except json.JSONDecodeError:
        raw = {}
    if isinstance(raw, dict):
        for k, v in raw.items():
            key_str = str(k).strip()
            if not key_str or key_str.lower() in SENSITIVE_HEADER_NAMES or key_str.lower() == "accept":
                continue
            headers.append({"key": key_str, "value": redact_sensitive_text(str(v))})
    return headers


def _make_postman_item(
    *,
    name: str,
    method: str,
    url_obj: dict[str, Any],
    headers: list[dict[str, str]],
    bearer_token_var: str | None = None,
    description: str = "",
    test_script_lines: list[str] | None = None,
    body_text: str | None = None,
) -> dict[str, Any]:
    request_obj: dict[str, Any] = {
        "method": method.upper(),
        "header": list(headers),
        "url": url_obj,
        "description": description,
    }
    if bearer_token_var:
        request_obj["auth"] = {
            "type": "bearer",
            "bearer": [{"key": "token", "value": bearer_token_var, "type": "string"}],
        }
    else:
        request_obj["auth"] = {"type": "noauth"}

    if body_text and method.upper() in {"POST", "PUT", "PATCH", "DELETE"}:
        request_obj["body"] = {
            "mode": "raw",
            "raw": body_text,
            "options": {"raw": {"language": "json"}},
        }

    item: dict[str, Any] = {"name": name, "request": request_obj}
    if test_script_lines:
        item["event"] = [
            {
                "listen": "test",
                "script": {"type": "text/javascript", "exec": test_script_lines},
            }
        ]
    return item


def build_postman_collection(
    *,
    target_id: int | None = None,
    endpoint_id: int | None = None,
) -> dict[str, Any]:
    """Generate a Postman Collection v2.1 JSON dictionary using synthetic test data."""
    target = db.session.get(Target, target_id) if target_id else Target.query.first()
    endpoint = db.session.get(Endpoint, endpoint_id) if endpoint_id else None
    if endpoint is None and target is not None:
        endpoint = Endpoint.query.filter_by(target_id=target.id).first()
    if endpoint is None:
        endpoint = Endpoint.query.first()

    base_url = target.base_url if target else (endpoint.target.base_url if endpoint and endpoint.target else "http://127.0.0.1:5001")
    ep_url = endpoint.endpoint_url if endpoint else f"{base_url}/api/vulnerable/profile"
    secure_ep_url = f"{base_url}/api/secure/profile"
    if endpoint and "/vulnerable/" not in endpoint.endpoint_url:
        secure_ep_url = endpoint.endpoint_url

    method = endpoint.http_method if endpoint else "GET"
    param_name = (endpoint.parameter_name if endpoint and endpoint.parameter_name else "userId")
    is_path = f"{{{param_name}}}" in ep_url
    safe_headers = _safe_postman_headers(endpoint)
    safe_body = None
    if endpoint and endpoint.request_body:
        safe_body = redact_sensitive_text(endpoint.request_body)

    test_ids = ["101", "102"]
    if endpoint and endpoint.test_ids_csv:
        parsed_ids = [x.strip() for x in endpoint.test_ids_csv.split(",") if x.strip()]
        if len(parsed_ids) >= 2:
            test_ids = parsed_ids[:2]
        elif len(parsed_ids) == 1:
            test_ids = [parsed_ids[0], "102" if parsed_ids[0] != "102" else "101"]

    items = [
        _make_postman_item(
            name="1. Unauthenticated Request",
            method=method,
            url_obj=_build_postman_url(ep_url, param_name, "{{object_a_id}}", is_path),
            headers=safe_headers,
            bearer_token_var=None,
            description="Verifies that unauthenticated callers are denied (expected HTTP 401/403 on private endpoints).",
            test_script_lines=[
                "pm.test('Unauthenticated access denied (401 or 403)', function () {",
                "    pm.expect(pm.response.code).to.be.oneOf([401, 403]);",
                "});",
            ],
            body_text=safe_body,
        ),
        _make_postman_item(
            name="2. Account A Authenticated Request",
            method=method,
            url_obj=_build_postman_url(ep_url, param_name, "{{object_a_id}}", is_path),
            headers=safe_headers,
            bearer_token_var="{{account_a_token}}",
            description="Synthetic Account A authenticated baseline request using dummy token.",
            test_script_lines=[
                "pm.test('Account A receives HTTP 200', function () {",
                "    pm.response.to.have.status(200);",
                "});",
            ],
            body_text=safe_body,
        ),
        _make_postman_item(
            name="3. Account B Authenticated Request",
            method=method,
            url_obj=_build_postman_url(ep_url, param_name, "{{object_b_id}}", is_path),
            headers=safe_headers,
            bearer_token_var="{{account_b_token}}",
            description="Synthetic Account B authenticated baseline request using dummy token.",
            test_script_lines=[
                "pm.test('Account B receives HTTP 200', function () {",
                "    pm.response.to.have.status(200);",
                "});",
            ],
            body_text=safe_body,
        ),
        _make_postman_item(
            name="4. Own-Object Authorization Test (Account A -> Object A)",
            method=method,
            url_obj=_build_postman_url(ep_url, param_name, "{{object_a_id}}", is_path),
            headers=safe_headers,
            bearer_token_var="{{account_a_token}}",
            description="Verifies Account A can access its own synthetic object ID.",
            test_script_lines=[
                "pm.test('Owner can access own object', function () {",
                "    pm.response.to.have.status(200);",
                "});",
            ],
            body_text=safe_body,
        ),
        _make_postman_item(
            name="5. Cross-Account Authorization Test (Account A -> Object B)",
            method=method,
            url_obj=_build_postman_url(ep_url, param_name, "{{object_b_id}}", is_path),
            headers=safe_headers,
            bearer_token_var="{{account_a_token}}",
            description="IDOR/BOLA probe: Account A requests Account B's synthetic object ID. Secure APIs must return 403 or 404.",
            test_script_lines=[
                "pm.test('Cross-account BOLA blocked (403 or 404)', function () {",
                "    pm.expect(pm.response.code).to.be.oneOf([403, 404]);",
                "});",
            ],
            body_text=safe_body,
        ),
        _make_postman_item(
            name="6. Secure Endpoint Retest (Account A -> Object B)",
            method=method,
            url_obj=_build_postman_url(secure_ep_url, param_name, "{{object_b_id}}", f"{{{param_name}}}" in secure_ep_url),
            headers=safe_headers,
            bearer_token_var="{{account_a_token}}",
            description="Regression retest confirming object-level ownership enforcement blocks cross-account access.",
            test_script_lines=[
                "pm.test('Secure/remediated endpoint enforces ownership (403/404)', function () {",
                "    pm.expect(pm.response.code).to.be.oneOf([403, 404]);",
                "});",
            ],
            body_text=safe_body,
        ),
    ]

    collection = {
        "info": {
            "_postman_id": str(uuid.uuid4()),
            "name": "IDOR_BOLA_Authorization_Test_Suite",
            "description": (
                "Synthetic authorization and IDOR/BOLA verification collection generated by "
                "API Security Assessment Center. Contains dummy credentials and synthetic IDs only."
            ),
            "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json",
        },
        "item": items,
        "variable": [
            {"key": "baseUrl", "value": base_url, "type": "string"},
            {"key": "account_a_token", "value": "dummy-synthetic-token-account-a", "type": "string"},
            {"key": "account_b_token", "value": "dummy-synthetic-token-account-b", "type": "string"},
            {"key": "object_a_id", "value": test_ids[0], "type": "string"},
            {"key": "object_b_id", "value": test_ids[1], "type": "string"},
        ],
    }
    return collection
