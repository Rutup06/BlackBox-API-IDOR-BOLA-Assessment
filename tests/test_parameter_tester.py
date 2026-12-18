"""Phase 4 tests: controlled URL parameter manipulation, safe limits, and IDOR matrix."""

from __future__ import annotations

import re

import pytest

from app import create_app
from config import TestingConfig
from database.models import TestResult, TestRun, db
from modules.endpoint_manager import ValidationError, create_endpoint, create_target
from modules.parameter_tester import (
    discover_endpoint_parameters,
    inspect_response_structure,
    run_parameter_idor_test,
)
from modules.request_tester import create_test_account
from tests.mock_api import LocalMockAPIServer


@pytest.fixture()
def test_app(tmp_path):
    class TempEvidenceConfig(TestingConfig):
        EVIDENCE_DIR = tmp_path / "evidence"

    app = create_app(TempEvidenceConfig)
    with app.app_context():
        yield app
        db.session.remove()
        db.drop_all()


@pytest.fixture()
def client(test_app):
    return test_app.test_client()


@pytest.fixture()
def mock_api():
    with LocalMockAPIServer() as server:
        yield server


def _extract_csrf(html: str) -> str:
    match = re.search(r'<meta name="csrf-token" content="([^"]+)"', html)
    assert match
    return match.group(1)


def _setup_target_and_accounts(test_app, base_url: str):
    target = create_target(
        name="Mock Lab",
        base_url=base_url,
        authorization_confirmed=True,
    )
    key = test_app.config["CREDENTIAL_ENCRYPTION_KEY"]
    acct_a = create_test_account(
        target_id=target.id,
        label="Account A",
        expected_owner_id="101",
        auth_type="bearer",
        credential_plaintext="token-user-a-synthetic",
        fernet_key=key,
    )
    acct_b = create_test_account(
        target_id=target.id,
        label="Account B",
        expected_owner_id="102",
        auth_type="bearer",
        credential_plaintext="token-user-b-synthetic",
        fernet_key=key,
    )
    return target, acct_a, acct_b


def test_secure_endpoint_parameter_matrix_blocks_cross_account_access(test_app, mock_api):
    target, acct_a, acct_b = _setup_target_and_accounts(test_app, mock_api.base_url)
    ep = create_endpoint(
        target_id=target.id,
        endpoint_url="/api/secure/profile",
        http_method="GET",
        parameter_name="userId",
        test_ids="101, 102",
        access_policy="owner_only",
    )

    run, results = run_parameter_idor_test(
        endpoint_id=ep.id,
        parameter_name="userId",
        test_ids_raw="101, 102",
        fernet_key=test_app.config["CREDENTIAL_ENCRYPTION_KEY"],
        evidence_dir=test_app.config["EVIDENCE_DIR"],
        account_a_id=acct_a.id,
        account_b_id=acct_b.id,
        include_unauthenticated=True,
        request_delay=0.0,
    )
    assert run.status == "completed"
    assert len(results) == 6

    lookup = {(r.test_identity, r.object_id): r for r in results}
    assert lookup[("Unauthenticated", "101")].response_status == 401
    assert lookup[("Unauthenticated", "102")].response_status == 401
    assert lookup[("Account A", "101")].result_classification == "Authorized access"
    assert lookup[("Account A", "102")].result_classification == "Unauthorized access blocked"
    assert lookup[("Account B", "102")].result_classification == "Authorized access"
    assert lookup[("Account B", "101")].result_classification == "Unauthorized access blocked"


def test_vulnerable_endpoint_detects_cross_account_access(test_app, mock_api):
    target, acct_a, acct_b = _setup_target_and_accounts(test_app, mock_api.base_url)
    ep = create_endpoint(
        target_id=target.id,
        endpoint_url="/api/vulnerable/profile",
        http_method="GET",
        parameter_name="userId",
        test_ids="101, 102",
        access_policy="owner_only",
    )

    run, results = run_parameter_idor_test(
        endpoint_id=ep.id,
        parameter_name="userId",
        test_ids_raw="101, 102",
        fernet_key=test_app.config["CREDENTIAL_ENCRYPTION_KEY"],
        evidence_dir=test_app.config["EVIDENCE_DIR"],
        account_a_id=acct_a.id,
        account_b_id=acct_b.id,
        include_unauthenticated=True,
        request_delay=0.0,
    )
    assert run.status == "completed"
    lookup = {(r.test_identity, r.object_id): r for r in results}
    assert lookup[("Account A", "101")].result_classification == "Authorized access"
    assert lookup[("Account A", "102")].result_classification == "Cross-account access observed"
    assert lookup[("Account B", "101")].result_classification == "Cross-account access observed"
    assert "email" in lookup[("Account A", "102")].analysis_summary


def test_path_parameter_replacement_and_public_endpoint_not_false_positive(test_app, mock_api):
    target, acct_a, acct_b = _setup_target_and_accounts(test_app, mock_api.base_url)
    ep_path = create_endpoint(
        target_id=target.id,
        endpoint_url="/api/secure/profile/{userId}",
        http_method="GET",
        parameter_name="userId",
        access_policy="owner_only",
    )
    assert "userId" in discover_endpoint_parameters(ep_path)

    run_path, path_results = run_parameter_idor_test(
        endpoint_id=ep_path.id,
        parameter_name="userId",
        test_ids_raw="101, 102",
        fernet_key=test_app.config["CREDENTIAL_ENCRYPTION_KEY"],
        evidence_dir=test_app.config["EVIDENCE_DIR"],
        account_a_id=acct_a.id,
        account_b_id=acct_b.id,
        include_unauthenticated=False,
        param_location="auto",
        request_delay=0.0,
    )
    assert run_path.status == "completed"
    lookup = {(r.test_identity, r.object_id): r for r in path_results}
    assert "/api/secure/profile/101" in lookup[("Account A", "101")].request_url
    assert lookup[("Account A", "101")].response_status == 200
    assert lookup[("Account A", "102")].response_status == 403

    # Public endpoint returning HTTP 200 must NOT be flagged as IDOR
    ep_pub = create_endpoint(
        target_id=target.id,
        endpoint_url="/api/public/health",
        http_method="GET",
        parameter_name="checkId",
        access_policy="public",
    )
    _, pub_results = run_parameter_idor_test(
        endpoint_id=ep_pub.id,
        parameter_name="checkId",
        test_ids_raw="1, 2",
        fernet_key=test_app.config["CREDENTIAL_ENCRYPTION_KEY"],
        evidence_dir=test_app.config["EVIDENCE_DIR"],
        include_unauthenticated=True,
        request_delay=0.0,
    )
    assert all(r.result_classification == "Expected public access" for r in pub_results)


def test_safe_limits_id_cap_and_rate_limit_abort(test_app, mock_api):
    target, acct_a, _ = _setup_target_and_accounts(test_app, mock_api.base_url)
    ep_rate = create_endpoint(
        target_id=target.id,
        endpoint_url="/api/rate-limited",
        http_method="GET",
        parameter_name="id",
    )

    with pytest.raises(ValidationError, match="limits test IDs to 10"):
        run_parameter_idor_test(
            endpoint_id=ep_rate.id,
            parameter_name="id",
            test_ids_raw=",".join(str(i) for i in range(1, 12)),
            fernet_key=test_app.config["CREDENTIAL_ENCRYPTION_KEY"],
            evidence_dir=test_app.config["EVIDENCE_DIR"],
            account_a_id=acct_a.id,
            max_test_ids=10,
            request_delay=0.0,
        )

    run, results = run_parameter_idor_test(
        endpoint_id=ep_rate.id,
        parameter_name="id",
        test_ids_raw="1, 2, 3, 4, 5",
        fernet_key=test_app.config["CREDENTIAL_ENCRYPTION_KEY"],
        evidence_dir=test_app.config["EVIDENCE_DIR"],
        account_a_id=acct_a.id,
        include_unauthenticated=False,
        max_consecutive_errors=3,
        request_delay=0.0,
    )
    assert run.status == "aborted"
    assert len(results) == 3
    assert all(r.response_status == 429 for r in results)


def test_parameter_testing_web_ui_flow(client, test_app, mock_api):
    target, acct_a, acct_b = _setup_target_and_accounts(test_app, mock_api.base_url)
    ep = create_endpoint(
        target_id=target.id,
        endpoint_url="/api/vulnerable/profile",
        http_method="GET",
        parameter_name="userId",
        test_ids="101, 102",
        access_policy="owner_only",
    )

    form_html = client.get("/testing/parameters").get_data(as_text=True)
    csrf_token = _extract_csrf(form_html)

    resp = client.post(
        "/testing/parameters",
        data={
            "csrf_token": csrf_token,
            "endpoint_id": str(ep.id),
            "parameter_name": "userId",
            "test_ids": "101, 102",
            "param_location": "query",
            "account_a_id": str(acct_a.id),
            "account_b_id": str(acct_b.id),
            "include_unauthenticated": "1",
            "request_delay": "0",
            "confirm_execution": "1",
        },
        follow_redirects=True,
    )
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert "Side-by-Side Response Comparison Matrix" in html
    assert "Cross-account access observed" in html
    assert TestRun.query.filter_by(test_type="parameter_idor").count() == 1
    assert TestResult.query.count() == 6

    summary = inspect_response_structure('{"userId": "102", "ownerId": "102", "email": "x@lab.local"}')
    assert summary.returned_owner_ids["ownerId"] == "102"
    assert "email" in summary.user_specific_fields
