"""Authentication and object-level authorization boundary comparison engine."""

from __future__ import annotations

import time
from dataclasses import dataclass
from pathlib import Path

from database.models import Endpoint, TestAccount, TestResult, TestRun, db, utc_now
from modules.endpoint_manager import ValidationError
from modules.parameter_tester import inspect_response_structure
from modules.request_tester import (
    DESTRUCTIVE_METHODS,
    RequestExecutionResult,
    execute_http_request,
    persist_test_result,
)


@dataclass
class AuthBoundaryCase:
    """Single planned boundary check in an Account A vs Account B comparison matrix."""

    case_name: str
    account: TestAccount | None
    target_object_id: str
    expected_outcome: str


def _evaluate_auth_case(
    *,
    case: AuthBoundaryCase,
    execution: RequestExecutionResult,
    access_policy: str,
    account_a_id_str: str,
    account_b_id_str: str,
) -> tuple[str, str]:
    """Evaluate a single auth boundary request against the endpoint's intended access policy."""
    if not execution.success or execution.response_status is None:
        return "Inconclusive", execution.analysis_summary or "Request did not receive an HTTP response."

    status = execution.response_status
    summary = inspect_response_structure(execution.raw_body_for_analysis)

    if status == 429:
        return "Inconclusive", "HTTP 429: Target rate-limited request; test paused safely."
    if status >= 500:
        return "Inconclusive", f"HTTP {status}: Server error prevented definitive authorization check."

    # 1. Unauthenticated case
    if case.account is None:
        if access_policy == "public":
            if 200 <= status < 300:
                return (
                    "Authorized access",
                    f"HTTP {status}: Endpoint access policy is 'public'; unauthenticated access is expected.",
                )
            return "Inconclusive", f"HTTP {status}: Public endpoint returned unexpected status."

        if status == 401:
            return (
                "Authentication required",
                "HTTP 401: Unauthenticated request properly rejected; authentication enforced.",
            )
        if status == 403:
            return (
                "Unauthorized access blocked",
                "HTTP 403: Unauthenticated request blocked by target.",
            )
        if 200 <= status < 300:
            return (
                "Potential authorization weakness",
                f"HTTP {status}: Endpoint policy is '{access_policy}', yet an unauthenticated request received HTTP {status}. Verify intended access control.",
            )
        return "Inconclusive", f"HTTP {status}: Unauthenticated test returned non-standard status."

    # 2. Authenticated cases (Account A or Account B)
    acct_owner = (case.account.expected_owner_id or "").strip()
    is_own_object = bool(acct_owner and case.target_object_id == acct_owner)

    if is_own_object:
        if 200 <= status < 300:
            return (
                "Authorized access",
                f"HTTP {status}: {case.account.label} successfully accessed its own object ({case.target_object_id}).",
            )
        if status in (401, 403):
            return (
                "Inconclusive",
                f"HTTP {status}: {case.account.label} was denied access to its own expected object ({case.target_object_id}); verify test token/owner ID.",
            )
        return "Inconclusive", f"HTTP {status}: Unexpected status when {case.account.label} accessed own object."

    # Cross-account object access attempt
    if status == 403:
        return (
            "Unauthorized access blocked",
            f"HTTP {status}: {case.account.label} (owner {acct_owner}) was blocked from accessing object {case.target_object_id}.",
        )
    if status == 404:
        return (
            "Unauthorized access blocked",
            f"HTTP {status}: Target returned 404 when {case.account.label} requested object {case.target_object_id}, preventing cross-account disclosure.",
        )
    if status == 401:
        return (
            "Authentication required",
            f"HTTP {status}: Target rejected {case.account.label}'s session; verify token validity.",
        )

    if 200 <= status < 300:
        if access_policy in ("public", "authenticated"):
            return (
                "Authorized access",
                f"HTTP {status}: Endpoint policy is '{access_policy}' (shared/non-owner-restricted); verify whether object-level restriction is required.",
            )

        returned_owners = set(summary.returned_owner_ids.values())
        other_owner = account_b_id_str if acct_owner == account_a_id_str else account_a_id_str
        if other_owner and other_owner in returned_owners:
            return (
                "Potential authorization weakness",
                f"HTTP {status}: {case.account.label} (owner {acct_owner}) accessed object {case.target_object_id} and received owner identifier '{other_owner}' with fields {summary.user_specific_fields}.",
            )
        return (
            "Potential authorization weakness",
            f"HTTP {status}: {case.account.label} (owner {acct_owner}) received HTTP {status} for object {case.target_object_id} on an owner-only endpoint.",
        )

    return "Inconclusive", f"HTTP {status}: Could not establish authorization result."


def run_auth_comparison_test(
    *,
    endpoint_id: int,
    account_a_id: int,
    account_b_id: int,
    fernet_key: str,
    evidence_dir: Path,
    parameter_name: str = "",
    object_a_id: str = "",
    object_b_id: str = "",
    param_location: str = "auto",
    include_unauthenticated: bool = True,
    request_delay: float = 0.5,
    max_consecutive_errors: int = 3,
    allow_destructive: bool = False,
    allow_private_lab: bool = True,
) -> tuple[TestRun, list[TestResult]]:
    """Run an Account A vs Account B vs Unauthenticated authorization boundary comparison."""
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

    acct_a = db.session.get(TestAccount, account_a_id)
    acct_b = db.session.get(TestAccount, account_b_id)
    if acct_a is None or acct_b is None:
        raise ValidationError("Both Test Account A and Test Account B must be selected.")
    if acct_a.id == acct_b.id:
        raise ValidationError("Test Account A and Test Account B must be two distinct test accounts.")
    if acct_a.target_id != endpoint.target_id or acct_b.target_id != endpoint.target_id:
        raise ValidationError("Selected test accounts must belong to the endpoint's target.")

    obj_a = (object_a_id or acct_a.expected_owner_id or "").strip()
    obj_b = (object_b_id or acct_b.expected_owner_id or "").strip()
    if not obj_a or not obj_b:
        raise ValidationError(
            "Both Account A Object ID and Account B Object ID are required (configure expected_owner_id or enter them explicitly)."
        )
    if obj_a == obj_b:
        raise ValidationError("Account A Object ID and Account B Object ID must be distinct.")

    clean_param = (parameter_name or endpoint.parameter_name or "").strip()
    if not clean_param:
        raise ValidationError("Object identifier parameter name is required (e.g., userId).")

    try:
        delay_sec = max(0.0, min(5.0, float(request_delay)))
    except (TypeError, ValueError) as exc:
        raise ValidationError("Request delay must be a number between 0 and 5 seconds.") from exc

    use_path_param = param_location == "path" or (
        param_location == "auto" and f"{{{clean_param}}}" in endpoint.endpoint_url
    )

    cases: list[AuthBoundaryCase] = [
        AuthBoundaryCase(
            case_name=f"{acct_a.label} accesses own object",
            account=acct_a,
            target_object_id=obj_a,
            expected_outcome="Authorized access",
        ),
        AuthBoundaryCase(
            case_name=f"{acct_a.label} accesses {acct_b.label} object",
            account=acct_a,
            target_object_id=obj_b,
            expected_outcome="Unauthorized access blocked",
        ),
        AuthBoundaryCase(
            case_name=f"{acct_b.label} accesses own object",
            account=acct_b,
            target_object_id=obj_b,
            expected_outcome="Authorized access",
        ),
        AuthBoundaryCase(
            case_name=f"{acct_b.label} accesses {acct_a.label} object",
            account=acct_b,
            target_object_id=obj_a,
            expected_outcome="Unauthorized access blocked",
        ),
    ]
    if include_unauthenticated:
        cases.append(
            AuthBoundaryCase(
                case_name="Unauthenticated access to private object",
                account=None,
                target_object_id=obj_a,
                expected_outcome="Authentication required",
            )
        )

    test_run = TestRun(
        target_id=endpoint.target_id,
        endpoint_id=endpoint.id,
        test_type="auth_comparison",
        status="running",
        notes=(
            f"Authorization boundary comparison ({acct_a.label} [{obj_a}] vs "
            f"{acct_b.label} [{obj_b}]) on parameter '{clean_param}'"
        ),
    )
    db.session.add(test_run)
    db.session.flush()

    results: list[TestResult] = []
    consecutive_errors = 0
    aborted_reason: str | None = None

    for idx, case in enumerate(cases):
        query_override = None if use_path_param else {clean_param: case.target_object_id}
        path_override = {clean_param: case.target_object_id} if use_path_param else None

        execution = execute_http_request(
            endpoint=endpoint,
            test_account=case.account,
            fernet_key=fernet_key,
            query_override=query_override,
            path_override=path_override,
            object_id=case.target_object_id,
            allow_destructive=allow_destructive,
            allow_private_lab=allow_private_lab,
        )

        classification, explanation = _evaluate_auth_case(
            case=case,
            execution=execution,
            access_policy=endpoint.access_policy,
            account_a_id_str=obj_a,
            account_b_id_str=obj_b,
        )
        execution.classification = classification
        execution.analysis_summary = f"[{case.case_name}] {explanation}"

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
                    f"Stopped early after {consecutive_errors} consecutive transport/rate-limit errors."
                )
                break
        else:
            consecutive_errors = 0

        if delay_sec > 0 and idx < len(cases) - 1:
            time.sleep(delay_sec)

    test_run.completed_at = utc_now()
    if aborted_reason:
        test_run.status = "aborted"
        test_run.notes = f"{test_run.notes} | {aborted_reason}"
    else:
        test_run.status = "completed"
    db.session.commit()
    return test_run, results
