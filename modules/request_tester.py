"""Controlled HTTP request testing engine and encrypted test account management."""

from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlencode, urlparse, urlunparse, parse_qsl

import requests

from database.models import Endpoint, Target, TestAccount, TestResult, TestRun, db, utc_now
from modules.endpoint_manager import ValidationError, validate_target_url
from modules.security_utils import (
    decrypt_credential,
    encrypt_credential,
    mask_headers,
    redact_sensitive_text,
)

logger = logging.getLogger(__name__)

ALLOWED_AUTH_TYPES = ("none", "bearer", "cookie", "header")
DESTRUCTIVE_METHODS = frozenset({"PUT", "PATCH", "DELETE"})
MAX_EVIDENCE_BODY_CHARS = 8192


@dataclass
class RequestExecutionResult:
    """Structured outcome of a single controlled HTTP test request."""

    success: bool
    test_identity: str
    object_id: str | None
    request_url: str
    http_method: str
    response_status: int | None = None
    response_time_ms: float | None = None
    response_size: int = 0
    content_type: str = ""
    masked_request_headers: dict[str, str] = field(default_factory=dict)
    masked_response_headers: dict[str, str] = field(default_factory=dict)
    redacted_response_body: str = ""
    raw_body_for_analysis: str = ""
    classification: str = "Inconclusive"
    analysis_summary: str = ""
    error_message: str | None = None


# --- Test Account Management ---


def create_test_account(
    *,
    target_id: int,
    label: str,
    expected_owner_id: str = "",
    auth_type: str = "bearer",
    credential_plaintext: str = "",
    header_name: str = "Authorization",
    fernet_key: str,
) -> TestAccount:
    """Create and persist an authorized synthetic test account with encrypted credentials."""
    target = db.session.get(Target, target_id)
    if target is None:
        raise ValidationError("Selected target does not exist.")

    clean_label = (label or "").strip()
    if not clean_label:
        raise ValidationError("Test account label is required (e.g., Account A).")
    if len(clean_label) > 80:
        raise ValidationError("Test account label must be 80 characters or fewer.")

    clean_auth_type = (auth_type or "bearer").strip().lower()
    if clean_auth_type not in ALLOWED_AUTH_TYPES:
        raise ValidationError("Unsupported authentication type.")

    clean_cred = (credential_plaintext or "").strip()
    if clean_auth_type != "none" and not clean_cred:
        raise ValidationError("Credential token or cookie value is required for this auth type.")

    clean_header = (header_name or "Authorization").strip()[:80] or "Authorization"
    encrypted = encrypt_credential(clean_cred, fernet_key) if clean_cred else None

    account = TestAccount(
        target_id=target.id,
        label=clean_label,
        expected_owner_id=(expected_owner_id or "").strip()[:120] or None,
        auth_type=clean_auth_type,
        header_name=clean_header,
        encrypted_credential=encrypted,
    )
    db.session.add(account)
    db.session.commit()
    return account


def delete_test_account(account_id: int) -> bool:
    """Remove a configured test account."""
    account = db.session.get(TestAccount, account_id)
    if account is None:
        return False
    db.session.delete(account)
    db.session.commit()
    return True


def list_test_accounts(target_id: int | None = None) -> list[TestAccount]:
    """List test accounts ordered by creation time."""
    q = TestAccount.query
    if target_id is not None:
        q = q.filter(TestAccount.target_id == target_id)
    return q.order_by(TestAccount.created_at.asc()).all()


# --- URL & Header Assembly ---


def build_request_url(
    base_url: str,
    query_params: dict[str, Any] | None = None,
    path_params: dict[str, Any] | None = None,
) -> str:
    """Substitute path placeholders and merge query parameters cleanly."""
    url = base_url
    if path_params:
        for key, value in path_params.items():
            url = url.replace(f"{{{key}}}", str(value))

    parsed = urlparse(url)
    existing_query = dict(parse_qsl(parsed.query, keep_blank_values=True))
    if query_params:
        for key, value in query_params.items():
            existing_query[str(key)] = "" if value is None else str(value)

    new_query = urlencode(existing_query)
    return urlunparse(
        (
            parsed.scheme,
            parsed.netloc,
            parsed.path,
            parsed.params,
            new_query,
            "",
        )
    )


def _build_auth_headers(
    base_headers: dict[str, Any],
    test_account: TestAccount | None,
    fernet_key: str,
) -> tuple[dict[str, str], str]:
    """Assemble HTTP headers including decrypted test account credentials in memory only."""
    headers = {str(k): str(v) for k, v in base_headers.items()}
    if test_account is None:
        return headers, "Unauthenticated"

    identity = test_account.label
    if test_account.auth_type == "none" or not test_account.encrypted_credential:
        return headers, identity

    secret = decrypt_credential(test_account.encrypted_credential, fernet_key)
    if test_account.auth_type == "bearer":
        value = secret if secret.lower().startswith("bearer ") else f"Bearer {secret}"
        headers["Authorization"] = value
    elif test_account.auth_type == "cookie":
        headers["Cookie"] = secret
    elif test_account.auth_type == "header":
        headers[test_account.header_name or "X-API-Key"] = secret

    return headers, identity


def _classify_single_response(status_code: int) -> tuple[str, str]:
    """Classify an individual HTTP response status without overclaiming IDOR."""
    if status_code == 401:
        return "Authentication required", "HTTP 401: Target requested authentication."
    if status_code == 403:
        return "Access denied", "HTTP 403: Access explicitly forbidden by target."
    if status_code == 404:
        return "Object not found", "HTTP 404: Resource identifier not found."
    if status_code == 429:
        return "Rate limited", "HTTP 429: Target indicated rate limiting."
    if 200 <= status_code < 300:
        return (
            "HTTP 2xx response",
            f"HTTP {status_code}: Endpoint returned a success response (requires authorization comparison before classifying IDOR).",
        )
    if 300 <= status_code < 400:
        return "Redirect response", f"HTTP {status_code}: Redirect returned (not followed)."
    if 500 <= status_code < 600:
        return "Server error", f"HTTP {status_code}: Target returned a server error."
    return "Inconclusive", f"HTTP {status_code}: Received non-standard status code."


# --- Controlled Request Execution ---


def execute_http_request(
    *,
    endpoint: Endpoint,
    test_account: TestAccount | None = None,
    fernet_key: str,
    query_override: dict[str, Any] | None = None,
    path_override: dict[str, Any] | None = None,
    headers_override: dict[str, Any] | None = None,
    body_override: str | None = None,
    object_id: str | None = None,
    allow_destructive: bool = False,
    allow_private_lab: bool = True,
    timeout_override: int | None = None,
) -> RequestExecutionResult:
    """Execute one controlled HTTP request against an authorized local/private target."""
    target = endpoint.target
    if target is None:
        raise ValidationError("Endpoint is not associated with a valid target.")

    if not target.authorization_confirmed:
        raise ValidationError(
            "Target authorization is not confirmed. Confirm authorization in Target Configuration before testing."
        )

    method = endpoint.http_method.upper()
    if method in DESTRUCTIVE_METHODS and not allow_destructive:
        raise ValidationError(
            f"Destructive HTTP method {method} is disabled by default. "
            "Confirm destructive-method testing explicitly to proceed."
        )

    base_query = json.loads(endpoint.query_params_json or "{}")
    if query_override:
        base_query.update(query_override)

    base_path = json.loads(endpoint.path_params_json or "{}")
    if path_override:
        base_path.update(path_override)

    base_headers = json.loads(endpoint.headers_json or "{}")
    if headers_override:
        base_headers.update(headers_override)

    full_url = build_request_url(endpoint.endpoint_url, base_query, base_path)
    # Re-validate destination right before sending to prevent SSRF/proxy abuse.
    validated_url = validate_target_url(full_url, allow_private_lab=allow_private_lab)

    request_headers, identity = _build_auth_headers(base_headers, test_account, fernet_key)
    masked_req_headers = mask_headers(request_headers)

    body_text = body_override if body_override is not None else endpoint.request_body
    json_payload = None
    data_payload = None
    if body_text and body_text.strip():
        try:
            json_payload = json.loads(body_text)
        except json.JSONDecodeError:
            data_payload = body_text

    timeout_sec = timeout_override or target.timeout_seconds or 10
    timeout_sec = max(1, min(30, int(timeout_sec)))

    logger.info(
        "Executing controlled %s request to %s as %s (headers=%s)",
        method,
        validated_url,
        identity,
        masked_req_headers,
    )

    started = time.perf_counter()
    try:
        resp = requests.request(
            method=method,
            url=validated_url,
            headers=request_headers,
            json=json_payload,
            data=data_payload,
            timeout=timeout_sec,
            allow_redirects=False,
        )
    except requests.ReadTimeout:
        elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
        return RequestExecutionResult(
            success=False,
            test_identity=identity,
            object_id=object_id,
            request_url=validated_url,
            http_method=method,
            response_time_ms=elapsed_ms,
            masked_request_headers=masked_req_headers,
            classification="Request timeout",
            analysis_summary=f"Target did not respond within {timeout_sec}s timeout.",
            error_message=f"Request timed out after {timeout_sec} seconds.",
        )
    except requests.ConnectionError:
        elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
        return RequestExecutionResult(
            success=False,
            test_identity=identity,
            object_id=object_id,
            request_url=validated_url,
            http_method=method,
            response_time_ms=elapsed_ms,
            masked_request_headers=masked_req_headers,
            classification="Connection error",
            analysis_summary="Could not establish connection to target API.",
            error_message="Connection failed: verify the local/lab target server is running.",
        )
    except requests.Timeout:
        elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
        return RequestExecutionResult(
            success=False,
            test_identity=identity,
            object_id=object_id,
            request_url=validated_url,
            http_method=method,
            response_time_ms=elapsed_ms,
            masked_request_headers=masked_req_headers,
            classification="Request timeout",
            analysis_summary=f"Target did not respond within {timeout_sec}s timeout.",
            error_message=f"Request timed out after {timeout_sec} seconds.",
        )
    except requests.RequestException:
        elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
        return RequestExecutionResult(
            success=False,
            test_identity=identity,
            object_id=object_id,
            request_url=validated_url,
            http_method=method,
            response_time_ms=elapsed_ms,
            masked_request_headers=masked_req_headers,
            classification="Inconclusive",
            analysis_summary="HTTP request failed safely due to client transport error.",
            error_message="HTTP request could not be completed.",
        )

    elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
    raw_bytes = resp.content or b""
    body_str = resp.text or ""
    redacted_body = redact_sensitive_text(body_str[:MAX_EVIDENCE_BODY_CHARS])
    masked_resp_headers = mask_headers(dict(resp.headers))
    classification, summary = _classify_single_response(resp.status_code)

    return RequestExecutionResult(
        success=True,
        test_identity=identity,
        object_id=object_id,
        request_url=validated_url,
        http_method=method,
        response_status=resp.status_code,
        response_time_ms=elapsed_ms,
        response_size=len(raw_bytes),
        content_type=resp.headers.get("Content-Type", "").split(";")[0].strip(),
        masked_request_headers=masked_req_headers,
        masked_response_headers=masked_resp_headers,
        redacted_response_body=redacted_body,
        raw_body_for_analysis=body_str,
        classification=classification,
        analysis_summary=summary,
    )


def save_sanitized_evidence(
    *,
    evidence_dir: Path,
    run_id: int,
    result_id: int,
    execution: RequestExecutionResult,
) -> str:
    """Write redacted request/response evidence JSON safely inside evidence_dir."""
    evidence_dir.mkdir(parents=True, exist_ok=True)
    safe_name = f"run_{int(run_id)}_result_{int(result_id)}.json"
    target_path = (evidence_dir / safe_name).resolve()
    if evidence_dir.resolve() not in target_path.parents:
        raise ValidationError("Invalid evidence storage path.")

    payload = {
        "test_run_id": run_id,
        "test_result_id": result_id,
        "test_identity": execution.test_identity,
        "object_id": execution.object_id,
        "http_method": execution.http_method,
        "request_url": redact_sensitive_text(execution.request_url),
        "request_headers_masked": execution.masked_request_headers,
        "response_status": execution.response_status,
        "response_time_ms": execution.response_time_ms,
        "response_size_bytes": execution.response_size,
        "content_type": execution.content_type,
        "response_headers_masked": execution.masked_response_headers,
        "response_body_redacted": execution.redacted_response_body,
        "classification": execution.classification,
        "analysis_summary": execution.analysis_summary,
        "error_message": execution.error_message,
    }
    target_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return safe_name


def persist_test_result(
    *,
    test_run: TestRun,
    execution: RequestExecutionResult,
    evidence_dir: Path,
) -> TestResult:
    """Persist a TestResult row in SQLite and write its sanitized evidence file."""
    record = TestResult(
        test_run_id=test_run.id,
        test_identity=execution.test_identity,
        object_id=execution.object_id,
        request_url=redact_sensitive_text(execution.request_url)[:512],
        http_method=execution.http_method,
        response_status=execution.response_status,
        response_time=execution.response_time_ms,
        response_size=execution.response_size,
        content_type=execution.content_type[:120] if execution.content_type else None,
        result_classification=execution.classification,
        analysis_summary=execution.analysis_summary,
    )
    db.session.add(record)
    db.session.flush()

    evidence_file = save_sanitized_evidence(
        evidence_dir=evidence_dir,
        run_id=test_run.id,
        result_id=record.id,
        execution=execution,
    )
    record.evidence_reference = evidence_file
    db.session.commit()
    return record


def run_single_request_test(
    *,
    endpoint_id: int,
    test_account_id: int | None = None,
    fernet_key: str,
    evidence_dir: Path,
    query_override_raw: str = "",
    body_override_raw: str = "",
    object_id: str | None = None,
    allow_destructive: bool = False,
    allow_private_lab: bool = True,
) -> tuple[TestRun, TestResult]:
    """Create a TestRun, execute one controlled HTTP request, and store evidence."""
    endpoint = db.session.get(Endpoint, endpoint_id)
    if endpoint is None:
        raise ValidationError("Selected endpoint does not exist.")

    account = None
    if test_account_id:
        account = db.session.get(TestAccount, test_account_id)
        if account is None or account.target_id != endpoint.target_id:
            raise ValidationError("Selected test account does not belong to this endpoint's target.")

    query_override = None
    if query_override_raw and query_override_raw.strip():
        try:
            parsed = json.loads(query_override_raw)
        except json.JSONDecodeError as exc:
            raise ValidationError("Query parameter override must be valid JSON.") from exc
        if not isinstance(parsed, dict):
            raise ValidationError("Query parameter override must be a JSON object.")
        query_override = parsed

    body_override = None
    if body_override_raw and body_override_raw.strip():
        try:
            json.loads(body_override_raw)
        except json.JSONDecodeError as exc:
            raise ValidationError("Request body override must be valid JSON.") from exc
        body_override = body_override_raw.strip()

    # Validate pre-flight authorization & method before creating TestRun
    if not endpoint.target or not endpoint.target.authorization_confirmed:
        raise ValidationError(
            "Target authorization is not confirmed. Confirm authorization in Target Configuration before testing."
        )
    if endpoint.http_method.upper() in DESTRUCTIVE_METHODS and not allow_destructive:
        raise ValidationError(
            f"HTTP {endpoint.http_method.upper()} is a destructive method and requires explicit confirmation."
        )

    test_run = TestRun(
        target_id=endpoint.target_id,
        endpoint_id=endpoint.id,
        test_type="manual_request",
        status="running",
        notes=f"Single controlled request using {account.label if account else 'Unauthenticated'}",
    )
    db.session.add(test_run)
    db.session.flush()

    execution = execute_http_request(
        endpoint=endpoint,
        test_account=account,
        fernet_key=fernet_key,
        query_override=query_override,
        body_override=body_override,
        object_id=object_id,
        allow_destructive=allow_destructive,
        allow_private_lab=allow_private_lab,
    )
    test_run.status = "completed" if execution.success else "error"
    test_run.completed_at = utc_now()

    result = persist_test_result(
        test_run=test_run,
        execution=execution,
        evidence_dir=evidence_dir,
    )
    return test_run, result


def load_evidence_payload(evidence_dir: Path, evidence_reference: str | None) -> dict[str, Any] | None:
    """Safely load a sanitized evidence JSON file from evidence_dir."""
    if not evidence_reference:
        return None
    safe_filename = Path(evidence_reference).name
    candidate = (evidence_dir / safe_filename).resolve()
    if evidence_dir.resolve() not in candidate.parents or not candidate.is_file():
        return None
    try:
        return json.loads(candidate.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
