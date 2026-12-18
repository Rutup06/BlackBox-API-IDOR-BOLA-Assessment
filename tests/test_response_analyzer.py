"""Phase 6 & 9 tests: response analyzer field detection, masking, and comparison."""

from __future__ import annotations

import json

import pytest

from app import create_app
from config import TestingConfig
from database.models import TestResult, TestRun, db
from modules.endpoint_manager import create_endpoint, create_target
from modules.response_analyzer import analyze_single_result, analyze_test_run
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


def test_analyze_single_result_masks_pii_and_respects_custom_fields(test_app):
    target = create_target(
        name="Analyzer Lab",
        base_url="http://127.0.0.1:5001",
        authorization_confirmed=True,
    )
    ep = create_endpoint(target_id=target.id, endpoint_url="/api/secure/profile")
    run = TestRun(
        target_id=target.id,
        endpoint_id=ep.id,
        test_type="manual_request",
        status="completed",
    )
    db.session.add(run)
    db.session.flush()

    res = TestResult(
        test_run_id=run.id,
        test_identity="Account A",
        object_id="101",
        request_url="http://127.0.0.1:5001/api/secure/profile?userId=101",
        http_method="GET",
        response_status=200,
        response_time=10.5,
        response_size=140,
        content_type="application/json",
        result_classification="Authorized access",
    )
    db.session.add(res)
    db.session.commit()

    payload = {
        "response_body_redacted": json.dumps(
            {
                "userId": "101",
                "ownerId": "101",
                "email": "alice.synthetic@lab.local",
                "phone": "+1-555-0101",
                "internalTaxId": "TAX-998877",
            }
        )
    }
    analyzed = analyze_single_result(
        result=res,
        evidence_payload=payload,
        custom_sensitive_fields={"internalTaxId"},
    )
    assert analyzed.is_json is True
    assert analyzed.owner_identifiers["ownerId"] == "101"
    assert "email" in analyzed.sensitive_fields_detected
    assert "phone" in analyzed.sensitive_fields_detected
    assert "internalTaxId" in analyzed.sensitive_fields_detected
    # Sensitive values are masked in samples
    assert "alice.synthetic@lab.local" not in analyzed.masked_sensitive_samples["email"]
    assert "***" in analyzed.masked_sensitive_samples["email"]
    assert "severity depends on authorization context" in analyzed.context_note


def test_analyze_test_run_aggregates_sizes_and_statuses(test_app):
    with LocalMockAPIServer() as server:
        target = create_target(
            name="Mock API",
            base_url=server.base_url,
            authorization_confirmed=True,
        )
        ep = create_endpoint(target_id=target.id, endpoint_url="/api/secure/profile")
        run = TestRun(
            target_id=target.id,
            endpoint_id=ep.id,
            test_type="auth_comparison",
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
                    response_size=220,
                    result_classification="Authorized access",
                ),
                TestResult(
                    test_run_id=run.id,
                    test_identity="Unauthenticated",
                    object_id="101",
                    response_status=401,
                    response_size=45,
                    result_classification="Authentication required",
                ),
            ]
        )
        db.session.commit()

        summary = analyze_test_run(test_run=run, evidence_dir=test_app.config["EVIDENCE_DIR"])
        assert summary["total_requests"] == 2
        assert summary["distinct_statuses"] == [200, 401]
        assert summary["min_size_bytes"] == 45
        assert summary["max_size_bytes"] == 220
