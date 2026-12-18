"""Phase 2 tests: SSRF/URL validation, target CRUD, endpoint management, and JSON/CSV import."""

from __future__ import annotations

import io
import json
import re

import pytest

from app import create_app
from config import TestingConfig
from database.models import Endpoint, Target, db
from modules.endpoint_manager import (
    ValidationError,
    create_endpoint,
    create_target,
    import_endpoints_from_content,
    parse_test_ids,
    search_endpoints,
    validate_endpoint_url,
    validate_target_url,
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


def _extract_csrf(html: str) -> str:
    match = re.search(r'<meta name="csrf-token" content="([^"]+)"', html)
    assert match, "CSRF token meta tag missing"
    return match.group(1)


def test_validate_target_url_allows_local_and_private_lab():
    assert validate_target_url("http://localhost:3000/api/") == "http://localhost:3000/api"
    assert validate_target_url("http://127.0.0.1:5001") == "http://127.0.0.1:5001"
    assert validate_target_url("http://192.168.10.25:8080/v1") == "http://192.168.10.25:8080/v1"


@pytest.mark.parametrize(
    "blocked_url",
    [
        "http://169.254.169.254/latest/meta-data",
        "http://8.8.8.8/api",
        "https://example.com/api",
        "ftp://127.0.0.1:3000/api",
        "http://user:pass@127.0.0.1:3000/api",
        "http://0.0.0.0:3000/api",
        "not-a-url",
    ],
)
def test_validate_target_url_blocks_ssrf_and_public_targets(blocked_url):
    with pytest.raises(ValidationError):
        validate_target_url(blocked_url)


def test_validate_endpoint_url_enforces_target_origin():
    base = "http://localhost:3000"
    assert validate_endpoint_url("/api/example", base) == "http://localhost:3000/api/example"
    assert (
        validate_endpoint_url("http://localhost:3000/api/profile", base)
        == "http://localhost:3000/api/profile"
    )
    with pytest.raises(ValidationError):
        validate_endpoint_url("http://127.0.0.1:9999/api/other", base)


def test_parse_test_ids_enforces_max_limit():
    assert parse_test_ids("101, 102, 101", max_ids=10) == "101,102"
    with pytest.raises(ValidationError):
        parse_test_ids(",".join(str(i) for i in range(1, 12)), max_ids=10)


def test_target_crud_and_csrf_protection(client, test_app):
    # POST without CSRF token must be rejected
    no_csrf = client.post(
        "/targets",
        data={"name": "Lab", "base_url": "http://localhost:3000"},
    )
    assert no_csrf.status_code == 400

    page = client.get("/targets").get_data(as_text=True)
    csrf_token = _extract_csrf(page)

    create_resp = client.post(
        "/targets",
        data={
            "csrf_token": csrf_token,
            "name": "Local Lab API",
            "app_url": "http://localhost:3000",
            "base_url": "http://localhost:3000",
            "timeout_seconds": "12",
            "environment_type": "localhost",
            "authorized_scope_notes": "Synthetic internship lab",
            "authorization_confirmed": "1",
        },
        follow_redirects=True,
    )
    assert create_resp.status_code == 200
    assert "Local Lab API" in create_resp.get_data(as_text=True)

    target = Target.query.first()
    assert target is not None
    assert target.authorization_confirmed is True
    assert target.timeout_seconds == 12

    update_resp = client.post(
        f"/targets/{target.id}/update",
        data={
            "csrf_token": csrf_token,
            "name": "Updated Lab API",
            "app_url": "",
            "base_url": "http://127.0.0.1:5001",
            "timeout_seconds": "8",
            "environment_type": "private_lab",
            "authorized_scope_notes": "Updated notes",
        },
        follow_redirects=True,
    )
    assert update_resp.status_code == 200
    db.session.refresh(target)
    assert target.name == "Updated Lab API"
    assert target.authorization_confirmed is False

    del_resp = client.post(
        f"/targets/{target.id}/delete",
        data={"csrf_token": csrf_token},
        follow_redirects=True,
    )
    assert del_resp.status_code == 200
    assert Target.query.count() == 0


def test_endpoint_crud_search_and_header_masking(client, test_app):
    target = create_target(
        name="Local Lab",
        base_url="http://localhost:3000",
        authorization_confirmed=True,
    )
    page = client.get("/endpoints").get_data(as_text=True)
    csrf_token = _extract_csrf(page)

    resp = client.post(
        "/endpoints",
        data={
            "csrf_token": csrf_token,
            "target_id": str(target.id),
            "endpoint_url": "/api/example",
            "http_method": "GET",
            "parameter_name": "userId",
            "test_ids": "101, 102",
            "query_params": '{"userId": "101"}',
            "path_params": "{}",
            "headers": '{"Authorization": "Bearer secret-lab-token", "Accept": "application/json"}',
            "category": "User Profile",
            "access_policy": "owner_only",
            "description": "Synthetic profile lookup",
        },
        follow_redirects=True,
    )
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert "http://localhost:3000/api/example" in html
    assert "secret-lab-token" not in html

    found = search_endpoints(query="userId", target_id=target.id, http_method="GET")
    assert len(found) == 1
    assert found[0].test_ids_csv == "101,102"

    ep_id = found[0].id
    upd = client.post(
        f"/endpoints/{ep_id}/update",
        data={
            "csrf_token": csrf_token,
            "target_id": str(target.id),
            "endpoint_url": "/api/profile",
            "http_method": "POST",
            "parameter_name": "accountId",
            "test_ids": "201, 202",
            "query_params": "{}",
            "path_params": "{}",
            "headers": '{"Accept": "application/json"}',
            "request_body": '{"accountId": 201}',
            "category": "User Profile",
            "access_policy": "owner_only",
            "description": "Updated profile endpoint",
        },
        follow_redirects=True,
    )
    assert upd.status_code == 200
    ep = db.session.get(Endpoint, ep_id)
    assert ep.http_method == "POST"
    assert ep.endpoint_url == "http://localhost:3000/api/profile"


def test_endpoint_json_and_csv_import(client, test_app):
    target = create_target(
        name="Import Lab",
        base_url="http://127.0.0.1:5001",
        authorization_confirmed=True,
    )

    json_payload = json.dumps(
        [
            {
                "endpoint_url": "/api/orders",
                "http_method": "GET",
                "parameter_name": "orderId",
                "test_ids": "1, 2",
                "category": "Orders & Billing",
                "description": "Order lookup",
            },
            {
                "endpoint_url": "https://evil.example.com/steal",
                "http_method": "GET",
            },
        ]
    )
    summary = import_endpoints_from_content(
        target_id=target.id,
        filename="endpoints.json",
        raw_content=json_payload,
    )
    assert summary["imported"] == 1
    assert len(summary["errors"]) == 1

    page = client.get("/endpoints").get_data(as_text=True)
    csrf_token = _extract_csrf(page)
    csv_content = (
        "endpoint_url,http_method,parameter_name,test_ids,category,description\n"
        "/api/docs,GET,docId,\"10, 11\",Documents & Files,Synthetic document endpoint\n"
    )
    upload_resp = client.post(
        "/endpoints/import",
        data={
            "csrf_token": csrf_token,
            "target_id": str(target.id),
            "file": (io.BytesIO(csv_content.encode("utf-8")), "endpoints.csv"),
        },
        content_type="multipart/form-data",
        follow_redirects=True,
    )
    assert upload_resp.status_code == 200
    assert "Imported 1 endpoint(s)." in upload_resp.get_data(as_text=True)
    assert Endpoint.query.count() == 2
