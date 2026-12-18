"""Phase 5 tests: authentication and authorization boundary comparison."""

from __future__ import annotations

import re

import pytest

from app import create_app
from config import TestingConfig
from database.models import TestRun, db
from modules.authentication_tester import run_auth_comparison_test
from modules.endpoint_manager import ValidationError, create_endpoint, create_target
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


def _setup(test_app, base_url: str):
    target = create_target(
        name="Auth Comparison Lab",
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


def test_auth_comparison_secure_endpoint_enforces_boundaries(test_app, mock_api):
    target, acct_a, acct_b = _setup(test_app, mock_api.base_url)
    ep = create_endpoint(
        target_id=target.id,
        endpoint_url="/api/secure/profile",
        http_method="GET",
        parameter_name="userId",
        access_policy="owner_only",
    )

    run, results = run_auth_comparison_test(
        endpoint_id=ep.id,
        account_a_id=acct_a.id,
        account_b_id=acct_b.id,
        fernet_key=test_app.config["CREDENTIAL_ENCRYPTION_KEY"],
        evidence_dir=test_app.config["EVIDENCE_DIR"],
        request_delay=0.0,
    )
    assert run.status == "completed"
    assert len(results) == 5

    by_pair = {(r.test_identity, r.object_id): r for r in results}
    assert by_pair[("Account A", "101")].result_classification == "Authorized access"
    assert by_pair[("Account A", "102")].result_classification == "Unauthorized access blocked"
    assert by_pair[("Account B", "102")].result_classification == "Authorized access"
    assert by_pair[("Account B", "101")].result_classification == "Unauthorized access blocked"
    assert by_pair[("Unauthenticated", "101")].result_classification == "Authentication required"


def test_auth_comparison_vulnerable_endpoint_flags_weakness(test_app, mock_api):
    target, acct_a, acct_b = _setup(test_app, mock_api.base_url)
    ep = create_endpoint(
        target_id=target.id,
        endpoint_url="/api/vulnerable/profile",
        http_method="GET",
        parameter_name="userId",
        access_policy="owner_only",
    )

    run, results = run_auth_comparison_test(
        endpoint_id=ep.id,
        account_a_id=acct_a.id,
        account_b_id=acct_b.id,
        fernet_key=test_app.config["CREDENTIAL_ENCRYPTION_KEY"],
        evidence_dir=test_app.config["EVIDENCE_DIR"],
        request_delay=0.0,
    )
    assert run.status == "completed"
    by_pair = {(r.test_identity, r.object_id): r for r in results}
    assert by_pair[("Account A", "101")].result_classification == "Authorized access"
    assert by_pair[("Account A", "102")].result_classification == "Potential authorization weakness"
    assert by_pair[("Account B", "101")].result_classification == "Potential authorization weakness"
    assert by_pair[("Unauthenticated", "101")].result_classification == "Authentication required"


def test_public_policy_does_not_treat_missing_auth_as_vulnerability(test_app, mock_api):
    target, acct_a, acct_b = _setup(test_app, mock_api.base_url)
    ep_pub = create_endpoint(
        target_id=target.id,
        endpoint_url="/api/public/health",
        http_method="GET",
        parameter_name="checkId",
        access_policy="public",
    )

    run, results = run_auth_comparison_test(
        endpoint_id=ep_pub.id,
        account_a_id=acct_a.id,
        account_b_id=acct_b.id,
        fernet_key=test_app.config["CREDENTIAL_ENCRYPTION_KEY"],
        evidence_dir=test_app.config["EVIDENCE_DIR"],
        request_delay=0.0,
    )
    assert run.status == "completed"
    unauth = [r for r in results if r.test_identity == "Unauthenticated"][0]
    assert unauth.result_classification == "Authorized access"


def test_distinct_accounts_required_and_ui_flow(client, test_app, mock_api):
    target, acct_a, acct_b = _setup(test_app, mock_api.base_url)
    ep = create_endpoint(
        target_id=target.id,
        endpoint_url="/api/secure/profile",
        http_method="GET",
        parameter_name="userId",
        access_policy="owner_only",
    )

    with pytest.raises(ValidationError, match="two distinct test accounts"):
        run_auth_comparison_test(
            endpoint_id=ep.id,
            account_a_id=acct_a.id,
            account_b_id=acct_a.id,
            fernet_key=test_app.config["CREDENTIAL_ENCRYPTION_KEY"],
            evidence_dir=test_app.config["EVIDENCE_DIR"],
        )

    html = client.get("/testing/auth").get_data(as_text=True)
    csrf_token = _extract_csrf(html)
    resp = client.post(
        "/testing/auth",
        data={
            "csrf_token": csrf_token,
            "endpoint_id": str(ep.id),
            "parameter_name": "userId",
            "param_location": "query",
            "account_a_id": str(acct_a.id),
            "object_a_id": "101",
            "account_b_id": str(acct_b.id),
            "object_b_id": "102",
            "include_unauthenticated": "1",
            "request_delay": "0",
            "confirm_execution": "1",
        },
        follow_redirects=True,
    )
    assert resp.status_code == 200
    body = resp.get_data(as_text=True)
    assert "Side-by-Side Response Comparison Matrix" in body
    assert "Unauthorized access blocked" in body
    assert TestRun.query.filter_by(test_type="auth_comparison").count() == 1
