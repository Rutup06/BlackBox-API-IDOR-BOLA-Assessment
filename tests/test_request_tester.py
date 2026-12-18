"""Phase 3 tests: encrypted test accounts, HTTP request engine, timeouts, and secret redaction."""

from __future__ import annotations

import json
import re

import pytest

from app import create_app
from config import TestingConfig
from database.models import TestAccount, TestResult, TestRun, db
from modules.endpoint_manager import ValidationError, create_endpoint, create_target
from modules.request_tester import (
    create_test_account,
    execute_http_request,
    load_evidence_payload,
    run_single_request_test,
)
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


def test_encrypted_test_account_never_exposes_plaintext(client, test_app):
    target = create_target(
        name="Mock Lab",
        base_url="http://127.0.0.1:5001",
        authorization_confirmed=True,
    )
    page = client.get("/targets").get_data(as_text=True)
    csrf_token = _extract_csrf(page)

    secret_token = "token-user-a-synthetic"
    resp = client.post(
        "/accounts",
        data={
            "csrf_token": csrf_token,
            "target_id": str(target.id),
            "label": "Account A",
            "expected_owner_id": "101",
            "auth_type": "bearer",
            "header_name": "Authorization",
            "credential": secret_token,
        },
        follow_redirects=True,
    )
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert "Account A" in html
    assert "Encrypted [REDACTED]" in html
    assert secret_token not in html

    acct = TestAccount.query.first()
    assert acct is not None
    assert acct.encrypted_credential is not None
    assert secret_token not in acct.encrypted_credential


def test_execute_get_bearer_and_cookie_against_mock_api(test_app, mock_api):
    target = create_target(
        name="Local Mock API",
        base_url=mock_api.base_url,
        timeout_seconds=5,
        authorization_confirmed=True,
    )
    ep = create_endpoint(
        target_id=target.id,
        endpoint_url="/api/secure/profile",
        http_method="GET",
        parameter_name="userId",
        query_params='{"userId": "101"}',
    )
    key = test_app.config["CREDENTIAL_ENCRYPTION_KEY"]
    acct_bearer = create_test_account(
        target_id=target.id,
        label="Account A Bearer",
        expected_owner_id="101",
        auth_type="bearer",
        credential_plaintext="token-user-a-synthetic",
        fernet_key=key,
    )
    acct_cookie = create_test_account(
        target_id=target.id,
        label="Account B Cookie",
        expected_owner_id="102",
        auth_type="cookie",
        credential_plaintext="session=cookie-user-b-synthetic",
        fernet_key=key,
    )

    # Unauthenticated -> 401
    _, res_unauth = run_single_request_test(
        endpoint_id=ep.id,
        test_account_id=None,
        fernet_key=key,
        evidence_dir=test_app.config["EVIDENCE_DIR"],
        object_id="101",
    )
    assert res_unauth.response_status == 401
    assert res_unauth.result_classification == "Authentication required"

    # Account A Bearer -> 200 own profile
    _, res_a = run_single_request_test(
        endpoint_id=ep.id,
        test_account_id=acct_bearer.id,
        fernet_key=key,
        evidence_dir=test_app.config["EVIDENCE_DIR"],
        object_id="101",
    )
    assert res_a.response_status == 200
    assert res_a.response_size > 0
    assert res_a.response_time is not None

    ev_a = load_evidence_payload(test_app.config["EVIDENCE_DIR"], res_a.evidence_reference)
    assert ev_a is not None
    assert ev_a["request_headers_masked"]["Authorization"] == "[REDACTED]"
    assert "token-user-a-synthetic" not in json.dumps(ev_a)

    # Account B Cookie accessing 101 -> 403 Forbidden
    _, res_b = run_single_request_test(
        endpoint_id=ep.id,
        test_account_id=acct_cookie.id,
        fernet_key=key,
        evidence_dir=test_app.config["EVIDENCE_DIR"],
        object_id="101",
    )
    assert res_b.response_status == 403
    assert res_b.result_classification == "Access denied"
    ev_b = load_evidence_payload(test_app.config["EVIDENCE_DIR"], res_b.evidence_reference)
    assert "cookie-user-b-synthetic" not in json.dumps(ev_b)


def test_post_json_and_response_secret_redaction(test_app, mock_api):
    target = create_target(
        name="Local Mock API",
        base_url=mock_api.base_url,
        authorization_confirmed=True,
    )
    ep = create_endpoint(
        target_id=target.id,
        endpoint_url="/api/echo",
        http_method="POST",
        headers='{"X-Lab-Trace": "phase3-check"}',
        request_body='{"action": "ping"}',
    )
    key = test_app.config["CREDENTIAL_ENCRYPTION_KEY"]
    run, res = run_single_request_test(
        endpoint_id=ep.id,
        fernet_key=key,
        evidence_dir=test_app.config["EVIDENCE_DIR"],
    )
    assert run.status == "completed"
    assert res.response_status == 200
    ev = load_evidence_payload(test_app.config["EVIDENCE_DIR"], res.evidence_reference)
    assert "synthetic-echo-secret-should-be-redacted" not in ev["response_body_redacted"]
    assert "[REDACTED]" in ev["response_body_redacted"]


def test_unconfirmed_target_and_destructive_methods_blocked(test_app, mock_api):
    unconfirmed = create_target(
        name="Unconfirmed Lab",
        base_url=mock_api.base_url,
        authorization_confirmed=False,
    )
    ep_get = create_endpoint(target_id=unconfirmed.id, endpoint_url="/api/public/health")
    key = test_app.config["CREDENTIAL_ENCRYPTION_KEY"]

    with pytest.raises(ValidationError, match="authorization is not confirmed"):
        run_single_request_test(
            endpoint_id=ep_get.id,
            fernet_key=key,
            evidence_dir=test_app.config["EVIDENCE_DIR"],
        )

    confirmed = create_target(
        name="Confirmed Lab",
        base_url=mock_api.base_url,
        authorization_confirmed=True,
    )
    ep_del = create_endpoint(
        target_id=confirmed.id,
        endpoint_url="/api/public/health",
        http_method="DELETE",
    )
    with pytest.raises(ValidationError, match="destructive method"):
        run_single_request_test(
            endpoint_id=ep_del.id,
            fernet_key=key,
            evidence_dir=test_app.config["EVIDENCE_DIR"],
        )


def test_timeout_and_connection_error_handled_safely(test_app, mock_api):
    target = create_target(
        name="Slow Target",
        base_url=mock_api.base_url,
        timeout_seconds=1,
        authorization_confirmed=True,
    )
    ep_slow = create_endpoint(target_id=target.id, endpoint_url="/api/slow")
    key = test_app.config["CREDENTIAL_ENCRYPTION_KEY"]

    run, res = run_single_request_test(
        endpoint_id=ep_slow.id,
        fernet_key=key,
        evidence_dir=test_app.config["EVIDENCE_DIR"],
    )
    assert run.status == "error"
    assert res.response_status is None
    assert res.result_classification == "Request timeout"

    # Unreachable local port
    dead_target = create_target(
        name="Dead Local Port",
        base_url="http://127.0.0.1:59999",
        timeout_seconds=1,
        authorization_confirmed=True,
    )
    ep_dead = create_endpoint(target_id=dead_target.id, endpoint_url="/api/health")
    exec_res = execute_http_request(endpoint=ep_dead, fernet_key=key)
    assert exec_res.success is False
    assert exec_res.classification == "Connection error"


def test_request_testing_console_and_results_ui_flow(client, test_app, mock_api):
    target = create_target(
        name="UI Mock Target",
        base_url=mock_api.base_url,
        authorization_confirmed=True,
    )
    ep = create_endpoint(
        target_id=target.id,
        endpoint_url="/api/public/health",
        http_method="GET",
    )

    console_html = client.get(f"/testing/requests?endpoint_id={ep.id}").get_data(as_text=True)
    csrf_token = _extract_csrf(console_html)

    resp = client.post(
        "/testing/requests",
        data={
            "csrf_token": csrf_token,
            "endpoint_id": str(ep.id),
            "test_account_id": "",
            "object_id": "health",
            "confirm_execution": "1",
        },
        follow_redirects=True,
    )
    assert resp.status_code == 200
    body = resp.get_data(as_text=True)
    assert "HTTP 200" in body
    assert "local_synthetic_lab" in body
    assert TestRun.query.count() == 1
    assert TestResult.query.count() == 1
