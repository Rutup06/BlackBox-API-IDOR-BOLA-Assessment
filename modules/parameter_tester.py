"""Controlled URL parameter manipulation and IDOR/BOLA test matrix engine."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from database.models import Endpoint, TestAccount, TestResult, TestRun, db, utc_now
from modules.endpoint_manager import ValidationError, parse_test_ids
from modules.request_tester import (
    DESTRUCTIVE_METHODS,
    RequestExecutionResult,
    execute_http_request,
    persist_test_result,
)

# Common synthetic object/owner identifier keys inspected in JSON responses.
OWNER_ID_KEYS = ("ownerId", "owner_id", "userId", "user_id", "accountId", "account_id")
OBJECT_ID_KEYS = ("id", "objectId", "object_id", "recordId", "record_id", "userId", "user_id")
USER_SPECIFIC_FIELD_KEYS = (
    "email",
    "phone",
    "phoneNumber",
    "address",
    "accountBalance",
    "balance",
    "ssn",
    "dob",
    "username",
    "fullName",
)


@dataclass
class ParameterComparisonSummary:
    """Extracted structural and ownership signals from an HTTP response body."""

    is_json: bool = False
    json_keys: list[str] = field(default_factory=list)
    returned_object_ids: dict[str, str] = field(default_factory=dict)
    returned_owner_ids: dict[str, str] = field(default_factory=dict)
    user_specific_fields: list[str] = field(default_factory=list)


def inspect_response_structure(body_text: str) -> ParameterComparisonSummary:
    """Inspect a JSON response body for schema keys, owner/object IDs, and user fields."""
    if not body_text or not body_text.strip():
        return ParameterComparisonSummary()

    try:
        parsed = json.loads(body_text)
    except json.JSONDecodeError:
        return ParameterComparisonSummary()

    if isinstance(parsed, list) and parsed and isinstance(parsed[0], dict):
        sample = parsed[0]
    elif isinstance(parsed, dict):
        sample = parsed
    else:
        return ParameterComparisonSummary(is_json=True)

    keys = sorted(str(k) for k in sample.keys())
    returned_objects: dict[str, str] = {}
    returned_owners: dict[str, str] = {}
    user_fields: list[str] = []

    for key in keys:
        val = sample.get(key)
        if val is None or isinstance(val, (dict, list)):
            if key in USER_SPECIFIC_FIELD_KEYS:
                user_fields.append(key)
            continue
        str_val = str(val)
        if key in OBJECT_ID_KEYS:
            returned_objects[key] = str_val
        if key in OWNER_ID_KEYS:
            returned_owners[key] = str_val
        if key in USER_SPECIFIC_FIELD_KEYS:
            user_fields.append(key)

    return ParameterComparisonSummary(
        is_json=True,
        json_keys=keys,
        returned_object_ids=returned_objects,
        returned_owner_ids=returned_owners,
        user_specific_fields=sorted(set(user_fields)),
    )


def _classify_parameter_case(
    *,
    execution: RequestExecutionResult,
    summary: ParameterComparisonSummary,
    account: TestAccount | None,
    object_id: str,
    access_policy: str,
    baseline_keys: set[str] | None,
) -> tuple[str, str]:
    """Classify a single parameter test result without overclaiming IDOR on HTTP 200 alone."""
    if not execution.success or execution.response_status is None:
        return execution.classification, execution.analysis_summary

    status = execution.response_status
    if status == 429:
        return "Rate limited", "HTTP 429: Target rate limit triggered; test safety guardrail active."
    if status == 401:
        return "Authentication required", "HTTP 401: Access rejected without valid authentication."
    if status == 403:
        return "Unauthorized access blocked", "HTTP 403: Target enforced authorization and blocked access."
    if status == 404:
        return "Object not found", "HTTP 404: Object identifier was not found or hidden by target."
    if status >= 500:
        return "Inconclusive", f"HTTP {status}: Target returned a server error."

    if 200 <= status < 300:
        if access_policy == "public":
            return "Expected public access", f"HTTP {status}: Public endpoint returned expected content."

        if account is None:
            if summary.user_specific_fields or summary.returned_owner_ids:
                return (
                    "Authentication weakness",
                    f"HTTP {status}: Unauthenticated request returned user-specific fields ({', '.join(summary.user_specific_fields or summary.returned_owner_ids.keys())}).",
                )
            return (
                "Potential authentication weakness",
                f"HTTP {status}: Private endpoint responded with 2xx without authentication; verify whether data is intentionally public.",
            )

        expected_owner = (account.expected_owner_id or "").strip()
        returned_owner_values = set(summary.returned_owner_ids.values())

        # Case 1: Account accessing its own expected object ID
        if expected_owner and object_id == expected_owner:
            return (
                "Authorized access",
                f"HTTP {status}: {account.label} accessed its own expected object ({object_id}).",
            )

        # Case 2: Account requesting a different object ID
        if expected_owner and object_id != expected_owner:
            if returned_owner_values and expected_owner not in returned_owner_values:
                return (
                    "Cross-account access observed",
                    f"HTTP {status}: {account.label} (expected owner {expected_owner}) received object owned by {sorted(returned_owner_values)} with fields {summary.user_specific_fields}.",
                )
            if summary.user_specific_fields or (baseline_keys and set(summary.json_keys) == baseline_keys):
                return (
                    "Potential authorization weakness",
                    f"HTTP {status}: {account.label} received a 2xx structured response for object {object_id} (expected owner {expected_owner}); verify object ownership.",
                )
            return (
                "Inconclusive",
                f"HTTP {status}: Response returned 2xx for object {object_id}, but ownership could not be established from response fields.",
            )

        return (
            "Inconclusive",
            f"HTTP {status}: Test account '{account.label}' has no expected_owner_id configured to confirm ownership boundaries.",
        )

    return "Inconclusive", f"HTTP {status}: Received non-2xx/non-auth status."


def discover_endpoint_parameters(endpoint: Endpoint) -> list[str]:
    """Identify candidate object identifier parameter names configured on an endpoint."""
    candidates: list[str] = []
    if endpoint.parameter_name:
        candidates.append(endpoint.parameter_name)

    for raw_json in (endpoint.query_params_json, endpoint.path_params_json):
        try:
            mapping = json.loads(raw_json or "{}")
            if isinstance(mapping, dict):
                for key in mapping.keys():
                    if key not in candidates:
                        candidates.append(str(key))
        except json.JSONDecodeError:
            continue

    # Check URL path placeholders like /api/users/{userId}
    url_part = endpoint.endpoint_url or ""
    start = 0
    while True:
        left = url_part.find("{", start)
        if left == -1:
            break
        right = url_part.find("}", left + 1)
        if right == -1:
            break
        token = url_part[left + 1 : right].strip()
        if token and token not in candidates:
            candidates.append(token)
        start = right + 1

    return candidates


def run_parameter_idor_test(
    *,
    endpoint_id: int,
    parameter_name: str,
    test_ids_raw: str | list[Any],
    fernet_key: str,
    evidence_dir: Path,
    account_a_id: int | None = None,
    account_b_id: int | None = None,
    include_unauthenticated: bool = True,
    param_location: str = "auto",
    request_delay: float = 0.5,
    max_test_ids: int = 10,
    max_consecutive_errors: int = 3,
    allow_destructive: bool = False,
    allow_private_lab: bool = True,
) -> tuple[TestRun, list[TestResult]]:
    """Execute controlled sequential parameter replacement tests with safe limits."""
    endpoint = db.session.get(Endpoint, endpoint_id)
    if endpoint is None:
        raise ValidationError("Selected endpoint does not exist.")
    if not endpoint.target or not endpoint.target.authorization_confirmed:
        raise ValidationError(
            "Target authorization is not confirmed. Confirm authorization in Target Configuration before testing."
        )

    if endpoint.http_method.upper() in DESTRUCTIVE_METHODS and not allow_destructive:
        raise ValidationError(
            f"HTTP {endpoint.http_method.upper()} is a destructive method and requires explicit confirmation."
        )

    clean_param = (parameter_name or endpoint.parameter_name or "").strip()
    if not clean_param:
        raise ValidationError("Object ID parameter name is required (e.g., userId).")

    ids_csv = parse_test_ids(test_ids_raw, max_ids=max_test_ids)
    test_ids = [item for item in ids_csv.split(",") if item]
    if not test_ids:
        raise ValidationError("Provide at least one manual test identifier (up to 10).")

    try:
        delay_sec = max(0.0, min(5.0, float(request_delay)))
    except (TypeError, ValueError) as exc:
        raise ValidationError("Request delay must be a number between 0 and 5 seconds.") from exc

    identities: list[TestAccount | None] = []
    if include_unauthenticated:
        identities.append(None)

    for acct_id in (account_a_id, account_b_id):
        if acct_id:
            acct = db.session.get(TestAccount, acct_id)
            if acct is None or acct.target_id != endpoint.target_id:
                raise ValidationError("Selected test account does not belong to this endpoint's target.")
            if all(existing is None or existing.id != acct.id for existing in identities):
                identities.append(acct)

    if not identities:
        raise ValidationError("Select at least one test identity (Unauthenticated or a Test Account).")

    use_path_param = param_location == "path" or (
        param_location == "auto" and f"{{{clean_param}}}" in endpoint.endpoint_url
    )

    test_run = TestRun(
        target_id=endpoint.target_id,
        endpoint_id=endpoint.id,
        test_type="parameter_idor",
        status="running",
        notes=f"Controlled parameter test on '{clean_param}' for IDs: {ids_csv}",
    )
    db.session.add(test_run)
    db.session.flush()

    results: list[TestResult] = []
    consecutive_errors = 0
    baseline_keys: set[str] | None = None
    aborted_reason: str | None = None

    # Order identities so authenticated own-object baselines run before cross-account probes
    ordered_identities = [i for i in identities if i is not None] + [i for i in identities if i is None]

    total_planned = len(ordered_identities) * len(test_ids)
    executed_count = 0

    for account in ordered_identities:
        if aborted_reason:
            break
        for obj_id in test_ids:
            if aborted_reason:
                break

            query_override = None if use_path_param else {clean_param: obj_id}
            path_override = {clean_param: obj_id} if use_path_param else None

            execution = execute_http_request(
                endpoint=endpoint,
                test_account=account,
                fernet_key=fernet_key,
                query_override=query_override,
                path_override=path_override,
                object_id=obj_id,
                allow_destructive=allow_destructive,
                allow_private_lab=allow_private_lab,
            )
            executed_count += 1

            summary = inspect_response_structure(execution.raw_body_for_analysis)
            if (
                account is not None
                and account.expected_owner_id
                and obj_id == account.expected_owner_id
                and execution.response_status is not None
                and 200 <= execution.response_status < 300
                and summary.json_keys
            ):
                baseline_keys = set(summary.json_keys)

            classification, explanation = _classify_parameter_case(
                execution=execution,
                summary=summary,
                account=account,
                object_id=obj_id,
                access_policy=endpoint.access_policy,
                baseline_keys=baseline_keys,
            )

            # Enrich explanation with structural comparison metadata (field names only, never secrets)
            structure_note = ""
            if summary.is_json:
                structure_note = (
                    f" | JSON keys: [{', '.join(summary.json_keys[:10])}]"
                    if summary.json_keys
                    else " | Empty JSON"
                )
                if summary.returned_owner_ids:
                    structure_note += f" | Returned owner IDs: {summary.returned_owner_ids}"
                if summary.user_specific_fields:
                    structure_note += f" | User fields: {', '.join(summary.user_specific_fields)}"

            execution.classification = classification
            execution.analysis_summary = f"{explanation}{structure_note}"

            stored = persist_test_result(
                test_run=test_run,
                execution=execution,
                evidence_dir=evidence_dir,
            )
            results.append(stored)

            is_error_or_ratelimit = (
                not execution.success
                or execution.response_status == 429
                or (execution.response_status is not None and execution.response_status >= 500)
            )
            if is_error_or_ratelimit:
                consecutive_errors += 1
                if consecutive_errors >= max_consecutive_errors:
                    aborted_reason = (
                        f"Stopped early after {consecutive_errors} consecutive errors or rate-limit (HTTP 429) responses."
                    )
                    break
            else:
                consecutive_errors = 0

            if delay_sec > 0 and executed_count < total_planned:
                time.sleep(delay_sec)

    test_run.completed_at = utc_now()
    if aborted_reason:
        test_run.status = "aborted"
        test_run.notes = f"{test_run.notes} | {aborted_reason}"
    else:
        test_run.status = "completed"
    db.session.commit()

    return test_run, results
