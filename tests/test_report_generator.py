"""Phase 8 & 9 tests: Markdown & PDF report generation, path sanitization, and secret redaction."""

from __future__ import annotations

import re

import pytest

from app import create_app
from config import TestingConfig
from database.models import db
from modules.authentication_tester import run_auth_comparison_test
from modules.endpoint_manager import create_endpoint, create_target
from modules.report_generator import (
    generate_assessment_reports,
    generate_disclosure_reports,
    sanitize_report_filename,
)
from modules.request_tester import create_test_account
from modules.vulnerability_detector import evaluate_test_run_findings
from tests.mock_api import LocalMockAPIServer


@pytest.fixture()
def test_app(tmp_path):
    class TempDirsConfig(TestingConfig):
        EVIDENCE_DIR = tmp_path / "evidence"
        REPORTS_DIR = tmp_path / "reports"

    app = create_app(TempDirsConfig)
    with app.app_context():
        yield app
        db.session.remove()
        db.drop_all()


@pytest.fixture()
def client(test_app):
    return test_app.test_client()


def _extract_csrf(html: str) -> str:
    match = re.search(r'<meta name="csrf-token" content="([^"]+)"', html)
    assert match
    return match.group(1)


def test_sanitize_report_filename_blocks_traversal():
    name = sanitize_report_filename("../../etc/passwd?evil", "md")
    assert "/" not in name
    assert "\\" not in name
    assert ".." not in name
    assert name.endswith(".md")


def test_report_generator_produces_16_section_markdown_and_valid_pdf_without_secrets(test_app, client):
    with LocalMockAPIServer() as server:
        target = create_target(
            name="Report Lab Target",
            base_url=server.base_url,
            authorization_confirmed=True,
            authorized_scope_notes="Bearer should-never-leak-token",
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
        ep_vuln = create_endpoint(
            target_id=target.id,
            endpoint_url="/api/vulnerable/profile",
            http_method="GET",
            parameter_name="userId",
            access_policy="owner_only",
        )
        run, _ = run_auth_comparison_test(
            endpoint_id=ep_vuln.id,
            account_a_id=acct_a.id,
            account_b_id=acct_b.id,
            fernet_key=key,
            evidence_dir=test_app.config["EVIDENCE_DIR"],
            request_delay=0.0,
        )
        evaluate_test_run_findings(test_run=run, evidence_dir=test_app.config["EVIDENCE_DIR"])

        paths = generate_assessment_reports(
            reports_dir=test_app.config["REPORTS_DIR"],
            report_format="both",
            filename_prefix="lab_assessment",
            target_id=target.id,
        )
        assert len(paths) == 2
        md_path = [p for p in paths if p.suffix == ".md"][0]
        pdf_path = [p for p in paths if p.suffix == ".pdf"][0]

        md_text = md_path.read_text(encoding="utf-8")
        for section_num in range(1, 17):
            assert f"## {section_num}." in md_text
        assert "Confirmed IDOR/BOLA" in md_text
        assert "Sanitized cURL Command (Authenticated):" in md_text
        assert "Sanitized cURL Command (Unauthenticated):" in md_text
        assert "<SYNTHETIC_TEST_TOKEN>" in md_text
        assert "token-user-a-synthetic" not in md_text
        assert "token-user-b-synthetic" not in md_text
        assert "should-never-leak-token" not in md_text

        pdf_bytes = pdf_path.read_bytes()
        assert pdf_bytes.startswith(b"%PDF-")
        assert len(pdf_bytes) > 1000

        # Test web UI generation + download
        reports_page = client.get("/reports").get_data(as_text=True)
        assert md_path.name in reports_page
        assert pdf_path.name in reports_page

        dl = client.get(f"/reports/download/{md_path.name}")
        assert dl.status_code == 200
        assert b"## 1. Cover Page" in dl.data

        csrf_token = _extract_csrf(reports_page)
        gen_resp = client.post(
            "/reports/generate",
            data={
                "csrf_token": csrf_token,
                "report_title": "UI Generated Report",
                "assessor_name": "Intern Tester",
                "target_id": str(target.id),
                "report_format": "pdf",
                "filename_prefix": "../bad/prefix",
            },
            follow_redirects=True,
        )
        assert gen_resp.status_code == 200
        assert "Generated report(s):" in gen_resp.get_data(as_text=True)

        # Test Dedicated Responsible Vulnerability Disclosure Report (Markdown & PDF)
        disc_paths = generate_disclosure_reports(
            reports_dir=test_app.config["REPORTS_DIR"],
            report_format="both",
            filename_prefix="disclosure_test",
        )
        assert len(disc_paths) == 2
        disc_md = [p for p in disc_paths if p.suffix == ".md"][0].read_text(encoding="utf-8")
        disc_pdf = [p for p in disc_paths if p.suffix == ".pdf"][0].read_bytes()
        for sec in range(1, 16):
            assert f"### {sec}." in disc_md
        assert "Responsible Vulnerability Disclosure Report" in disc_md
        assert "Expected versus Actual Response" in disc_md
        assert "Responsible Disclosure Statement" in disc_md
        assert "<SYNTHETIC_TEST_TOKEN>" in disc_md
        assert "token-user-a-synthetic" not in disc_md
        assert disc_pdf.startswith(b"%PDF-")

        disc_ui = client.post(
            "/reports/disclosure/generate",
            data={
                "csrf_token": csrf_token,
                "finding_id": "",
                "assessor_name": "Intern Researcher",
                "report_format": "markdown",
                "filename_prefix": "ui_disclosure",
            },
            follow_redirects=True,
        )
        assert disc_ui.status_code == 200
        assert "Generated Responsible Disclosure Report(s):" in disc_ui.get_data(as_text=True)
