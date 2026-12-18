"""Phase 1 tests: application setup, SQLite models, dashboard stats, and security controls."""

from __future__ import annotations

import logging

import pytest

from app import create_app
from config import TestingConfig
from database.models import Endpoint, Finding, Target, TestResult, TestRun, db
from modules.security_utils import (
    SecretRedactingFilter,
    decrypt_credential,
    encrypt_credential,
    mask_headers,
    mask_secret,
    redact_sensitive_text,
)


@pytest.fixture()
def test_app():
    app = create_app(TestingConfig)
    with app.app_context():
        yield app
        db.session.remove()
        db.drop_all()


@pytest.fixture()
def client(test_app):
    return test_app.test_client()


def test_dashboard_empty_db_has_zero_stats(client):
    """Dashboard must query SQLite directly and return zeros when empty."""
    response = client.get("/")
    assert response.status_code == 200
    html = response.get_data(as_text=True)
    assert "API Security Assessment Center" in html
    assert "Authorized Scope Policy" in html

    metrics_resp = client.get("/api/dashboard/metrics")
    assert metrics_resp.status_code == 200
    payload = metrics_resp.get_json()
    assert payload["stats"] == {
        "total_targets": 0,
        "total_endpoints": 0,
        "total_requests": 0,
        "tests_completed": 0,
        "confirmed_findings": 0,
        "potential_findings": 0,
        "inconclusive_tests": 0,
    }


def test_dashboard_stats_reflect_database_records(test_app, client):
    """Dashboard metrics and charts must reflect live SQLite rows."""
    target = Target(
        name="Local Mock Lab",
        base_url="http://127.0.0.1:5001",
        authorization_confirmed=True,
    )
    db.session.add(target)
    db.session.flush()

    endpoint = Endpoint(
        target_id=target.id,
        endpoint_url="http://127.0.0.1:5001/api/profile",
        http_method="GET",
        parameter_name="userId",
    )
    db.session.add(endpoint)
    db.session.flush()

    run = TestRun(
        target_id=target.id,
        endpoint_id=endpoint.id,
        test_type="parameter_idor",
        status="completed",
    )
    db.session.add(run)
    db.session.flush()

    db.session.add_all(
        [
            TestResult(
                test_run_id=run.id,
                test_identity="Account A",
                object_id="101",
                response_status=200,
                response_time=12.4,
                response_size=256,
                result_classification="Authorized access",
            ),
            TestResult(
                test_run_id=run.id,
                test_identity="Account B",
                object_id="101",
                response_status=500,
                response_time=15.0,
                response_size=64,
                result_classification="Inconclusive",
            ),
        ]
    )
    db.session.add(
        Finding(
            endpoint_id=endpoint.id,
            test_run_id=run.id,
            title="Synthetic Potential BOLA",
            vulnerability_type="Potential IDOR/BOLA",
            severity="High",
            description="Test record for dashboard metrics.",
        )
    )
    db.session.commit()

    metrics = client.get("/api/dashboard/metrics").get_json()
    assert metrics["stats"]["total_targets"] == 1
    assert metrics["stats"]["total_endpoints"] == 1
    assert metrics["stats"]["total_requests"] == 2
    assert metrics["stats"]["tests_completed"] == 1
    assert metrics["stats"]["confirmed_findings"] == 0
    assert metrics["stats"]["potential_findings"] == 1
    assert metrics["stats"]["inconclusive_tests"] == 1
    assert metrics["charts"]["severity_distribution"]["High"] == 1
    assert metrics["charts"]["endpoint_testing_status"]["Tested"] == 1


def test_sidebar_routes_and_security_headers(client):
    """All sidebar navigation routes render cleanly with defensive HTTP headers."""
    routes = [
        "/",
        "/targets",
        "/endpoints",
        "/testing/parameters",
        "/testing/auth",
        "/findings",
        "/reports",
        "/settings",
    ]
    for route in routes:
        resp = client.get(route)
        assert resp.status_code == 200, f"Route {route} failed with {resp.status_code}"
        assert resp.headers.get("X-Content-Type-Options") == "nosniff"
        assert resp.headers.get("X-Frame-Options") == "DENY"
        assert "Content-Security-Policy" in resp.headers


def test_404_error_handler_has_no_traceback(client):
    resp = client.get("/nonexistent-assessment-page")
    assert resp.status_code == 404
    body = resp.get_data(as_text=True)
    assert "Page Not Found" in body
    assert "Traceback" not in body


def test_credential_encryption_and_secret_redaction(test_app):
    key = test_app.config["CREDENTIAL_ENCRYPTION_KEY"]
    token = "Bearer super-secret-synthetic-token-12345"
    encrypted = encrypt_credential(token, key)
    assert encrypted != token
    assert decrypt_credential(encrypted, key) == token

    assert "12345" not in mask_secret(token)
    assert "[REDACTED]" in redact_sensitive_text(f"Authorization: {token}")
    assert mask_headers({"Authorization": token, "Accept": "application/json"}) == {
        "Authorization": "[REDACTED]",
        "Accept": "application/json",
    }

    filt = SecretRedactingFilter()
    record = logging.LogRecord(
        name="test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="Sending request with Bearer my-secret-jwt-value",
        args=(),
        exc_info=None,
    )
    filt.filter(record)
    assert "my-secret-jwt-value" not in record.msg
    assert "[REDACTED]" in record.msg
