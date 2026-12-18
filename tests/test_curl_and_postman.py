"""Automated tests for sanitized cURL command generator and Postman Collection JSON export."""

from __future__ import annotations

import json

import pytest

from app import create_app
from config import TestingConfig
from database.models import Finding, db
from modules.curl_generator import generate_finding_curl_commands
from modules.endpoint_manager import create_endpoint, create_target
from modules.postman_generator import build_postman_collection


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


def test_curl_generator_strips_secrets_and_outputs_auth_and_unauth(client, test_app):
    target = create_target(
        name="cURL Lab",
        base_url="http://127.0.0.1:5001",
        authorization_confirmed=True,
    )
    ep = create_endpoint(
        target_id=target.id,
        endpoint_url="/api/vulnerable/profile",
        http_method="POST",
        parameter_name="userId",
        query_params='{"include": "details"}',
        headers='{"Accept": "application/json", "X-Client-Version": "1.0", "Authorization": "Bearer secret-jwt-123", "Cookie": "session=secret-cookie-abc"}',
        request_body='{"userId": "102", "password": "plain-password-999"}',
        test_ids="101, 102",
    )
    finding = Finding(
        endpoint_id=ep.id,
        title="Confirmed IDOR/BOLA on Profile",
        vulnerability_type="Confirmed IDOR/BOLA",
        severity="Medium",
        http_method="POST",
        parameter_name="userId",
        test_account="Account A",
        expected_owner="101",
        actual_owner="102",
        http_status_code=200,
        description="Cross-account access confirmed.",
    )
    db.session.add(finding)
    db.session.commit()

    curls = generate_finding_curl_commands(finding)
    for cmd in (curls["authenticated"], curls["unauthenticated"]):
        assert "curl -i -X POST" in cmd
        assert "userId=102" in cmd
        assert "include=details" in cmd
        assert "X-Client-Version: 1.0" in cmd
        assert "secret-jwt-123" not in cmd
        assert "secret-cookie-abc" not in cmd
        assert "plain-password-999" not in cmd

    assert "<SYNTHETIC_TEST_TOKEN>" in curls["authenticated"]
    assert "<SYNTHETIC_TEST_TOKEN>" not in curls["unauthenticated"]
    assert "Authorization:" not in curls["unauthenticated"]

    findings_html = client.get("/findings").get_data(as_text=True)
    assert "Sanitized cURL (Authenticated)" in findings_html
    assert "Sanitized cURL (Unauthenticated)" in findings_html
    assert "js-copy-curl" in findings_html
    assert "secret-jwt-123" not in findings_html


def test_postman_collection_contains_all_six_synthetic_requests(client, test_app):
    target = create_target(
        name="Postman Lab",
        base_url="http://127.0.0.1:5001",
        authorization_confirmed=True,
    )
    ep = create_endpoint(
        target_id=target.id,
        endpoint_url="/api/vulnerable/profile",
        http_method="GET",
        parameter_name="userId",
        headers='{"X-Trace": "lab", "Authorization": "Bearer real-token-must-not-export"}',
        test_ids="101, 102",
    )

    collection = build_postman_collection(target_id=target.id, endpoint_id=ep.id)
    assert collection["info"]["schema"] == "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"
    assert len(collection["item"]) == 6

    names = [item["name"] for item in collection["item"]]
    assert any("Unauthenticated" in n for n in names)
    assert any("Account A Authenticated" in n for n in names)
    assert any("Account B Authenticated" in n for n in names)
    assert any("Own-Object" in n for n in names)
    assert any("Cross-Account" in n for n in names)
    assert any("Secure Endpoint Retest" in n for n in names)

    serialized = json.dumps(collection)
    assert "real-token-must-not-export" not in serialized
    assert "dummy-synthetic-token-account-a" in serialized
    assert "dummy-synthetic-token-account-b" in serialized

    resp = client.get(f"/reports/postman?target_id={target.id}&endpoint_id={ep.id}")
    assert resp.status_code == 200
    assert resp.mimetype == "application/json"
    assert "idor_bola_postman_collection.json" in resp.headers.get("Content-Disposition", "")
    downloaded = json.loads(resp.get_data(as_text=True))
    assert len(downloaded["item"]) == 6
