"""Sanitized cURL reproduction command generator for API security findings."""

from __future__ import annotations

import json
import shlex
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from database.models import Endpoint, Finding, TestResult
from modules.security_utils import SENSITIVE_HEADER_NAMES, redact_sensitive_text

_SENSITIVE_BODY_KEYS = frozenset(
    {
        "password",
        "passwd",
        "secret",
        "token",
        "access_token",
        "refresh_token",
        "api_key",
        "apikey",
        "authorization",
        "cookie",
        "session_id",
    }
)


def _sanitize_json_body(raw_body: str | None) -> str | None:
    """Redact sensitive JSON keys from request body before rendering in cURL."""
    if not raw_body or not raw_body.strip():
        return None
    try:
        parsed = json.loads(raw_body)
    except json.JSONDecodeError:
        return redact_sensitive_text(raw_body.strip())

    def _scrub(node: Any) -> Any:
        if isinstance(node, dict):
            return {
                k: ("[REDACTED]" if str(k).lower() in _SENSITIVE_BODY_KEYS else _scrub(v))
                for k, v in node.items()
            }
        if isinstance(node, list):
            return [_scrub(item) for item in node]
        if isinstance(node, str):
            return redact_sensitive_text(node)
        return node

    return json.dumps(_scrub(parsed))


def _resolve_tested_object_id(finding: Finding, endpoint: Endpoint | None) -> str | None:
    """Determine a representative tested object ID for reproduction commands."""
    if finding.actual_owner and finding.actual_owner.strip():
        return finding.actual_owner.strip()

    if finding.test_run_id:
        match = (
            TestResult.query.filter_by(test_run_id=finding.test_run_id)
            .filter(TestResult.object_id.isnot(None))
            .order_by(TestResult.id.asc())
            .all()
        )
        for res in match:
            if finding.test_account and res.test_identity == finding.test_account:
                if not finding.expected_owner or res.object_id != finding.expected_owner:
                    return res.object_id
        if match:
            return match[-1].object_id

    if endpoint and endpoint.test_ids_csv:
        ids = [x.strip() for x in endpoint.test_ids_csv.split(",") if x.strip()]
        if len(ids) > 1 and finding.expected_owner and ids[0] == finding.expected_owner:
            return ids[1]
        if ids:
            return ids[0]

    return None


def _build_reproduction_url(
    endpoint: Endpoint,
    parameter_name: str | None,
    object_id: str | None,
) -> str:
    """Build sanitized target URL with path/query parameters applied."""
    url = endpoint.endpoint_url
    try:
        path_params = json.loads(endpoint.path_params_json or "{}")
        if not isinstance(path_params, dict):
            path_params = {}
    except json.JSONDecodeError:
        path_params = {}

    if parameter_name and object_id and f"{{{parameter_name}}}" in url:
        path_params[parameter_name] = object_id

    for key, val in path_params.items():
        url = url.replace(f"{{{key}}}", str(val))

    parsed = urlparse(url)
    query_dict = dict(parse_qsl(parsed.query, keep_blank_values=True))

    try:
        ep_query = json.loads(endpoint.query_params_json or "{}")
        if isinstance(ep_query, dict):
            for k, v in ep_query.items():
                query_dict[str(k)] = "" if v is None else str(v)
    except json.JSONDecodeError:
        pass

    if parameter_name and object_id and f"{{{parameter_name}}}" not in endpoint.endpoint_url:
        query_dict[parameter_name] = object_id

    # Redact any accidental secret query parameter values
    sanitized_query = {}
    for k, v in query_dict.items():
        if k.lower() in _SENSITIVE_BODY_KEYS:
            sanitized_query[k] = "[REDACTED]"
        else:
            sanitized_query[k] = redact_sensitive_text(v)

    return urlunparse(
        (
            parsed.scheme,
            parsed.netloc,
            parsed.path,
            parsed.params,
            urlencode(sanitized_query),
            "",
        )
    )


def _extract_safe_headers(endpoint: Endpoint | None) -> dict[str, str]:
    """Return non-sensitive headers from endpoint definition, stripping auth/cookies."""
    headers: dict[str, str] = {"Accept": "application/json"}
    if endpoint is None:
        return headers

    try:
        raw = json.loads(endpoint.headers_json or "{}")
    except json.JSONDecodeError:
        raw = {}

    if isinstance(raw, dict):
        for key, value in raw.items():
            key_str = str(key).strip()
            if not key_str or key_str.lower() in SENSITIVE_HEADER_NAMES:
                continue
            headers[key_str] = redact_sensitive_text(str(value))

    if endpoint.request_body and "Content-Type" not in {k.title(): v for k, v in headers.items()}:
        headers["Content-Type"] = "application/json"

    return headers


def _format_curl(
    *,
    method: str,
    url: str,
    headers: dict[str, str],
    body: str | None = None,
    include_auth_placeholder: bool = False,
) -> str:
    """Format a portable, sanitized cURL command with non-sensitive headers and optional auth placeholder."""
    lines = [f"curl -i -X {shlex.quote(method.upper())} {shlex.quote(url)}"]

    for key, value in headers.items():
        safe_val = redact_sensitive_text(value)
        lines.append(f"  -H {shlex.quote(f'{key}: {safe_val}')}")

    if include_auth_placeholder:
        lines.append(f"  -H {shlex.quote('Authorization: Bearer <SYNTHETIC_TEST_TOKEN>')}")

    if body and method.upper() in {"POST", "PUT", "PATCH", "DELETE"}:
        lines.append(f"  -d {shlex.quote(body)}")

    return " \\\n".join(lines)


def generate_finding_curl_commands(finding: Finding) -> dict[str, str]:
    """Generate sanitized authenticated and unauthenticated cURL commands for a Finding."""
    endpoint = finding.endpoint
    method = (finding.http_method or (endpoint.http_method if endpoint else "GET") or "GET").upper()
    param_name = finding.parameter_name or (endpoint.parameter_name if endpoint else None)
    obj_id = _resolve_tested_object_id(finding, endpoint)

    if endpoint is not None:
        target_url = _build_reproduction_url(endpoint, param_name, obj_id)
        safe_headers = _extract_safe_headers(endpoint)
        safe_body = _sanitize_json_body(endpoint.request_body)
    else:
        target_url = "http://127.0.0.1:5001/api/example"
        safe_headers = {"Accept": "application/json"}
        safe_body = None

    unauthenticated_cmd = _format_curl(
        method=method,
        url=target_url,
        headers=safe_headers,
        body=safe_body,
        include_auth_placeholder=False,
    )
    authenticated_cmd = _format_curl(
        method=method,
        url=target_url,
        headers=safe_headers,
        body=safe_body,
        include_auth_placeholder=True,
    )

    return {
        "method": method,
        "url": target_url,
        "unauthenticated": unauthenticated_cmd,
        "authenticated": authenticated_cmd,
    }
