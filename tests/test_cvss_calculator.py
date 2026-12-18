"""Automated tests for the official CVSS 3.1 Base Score Calculator."""

from __future__ import annotations

import re

import pytest

from app import create_app
from config import TestingConfig
from database.models import Finding, db
from modules.cvss_calculator import calculate_cvss_31, parse_cvss_vector
from modules.endpoint_manager import ValidationError, create_endpoint, create_target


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
    assert match
    return match.group(1)


@pytest.mark.parametrize(
    "metrics,expected_score,expected_sev",
    [
        # Unauthenticated remote high confidentiality leak
        (("N", "L", "N", "N", "U", "H", "N", "N"), 7.5, "High"),
        # Authenticated low-privilege IDOR reading private object
        (("N", "L", "L", "N", "U", "H", "N", "N"), 6.5, "Medium"),
        # Authenticated IDOR reading & modifying private objects
        (("N", "L", "L", "N", "U", "H", "H", "N"), 8.1, "High"),
        # Scope changed maximum impact
        (("N", "L", "N", "N", "C", "H", "H", "H"), 10.0, "Critical"),
        # Scope changed with Low PR (PR:L=0.68) and High C
        (("N", "L", "L", "N", "C", "H", "N", "N"), 7.7, "High"),
        # Low impact local physical vector
        (("P", "H", "H", "R", "U", "L", "N", "N"), 1.6, "Low"),
        # Zero impact -> 0.0 None
        (("N", "L", "N", "N", "U", "N", "N", "N"), 0.0, "None"),
    ],
)
def test_official_cvss_31_base_scores(metrics, expected_score, expected_sev):
    av, ac, pr, ui, s, c, i, a = metrics
    res = calculate_cvss_31(av=av, ac=ac, pr=pr, ui=ui, s=s, c=c, i=i, a=a)
    assert res.base_score == expected_score
    assert res.severity == expected_sev
    assert res.vector_string == f"CVSS:3.1/AV:{av}/AC:{ac}/PR:{pr}/UI:{ui}/S:{s}/C:{c}/I:{i}/A:{a}"


def test_cvss_requires_justifications_when_enforced():
    with pytest.raises(ValidationError, match="Justification is required"):
        calculate_cvss_31(
            av="N",
            ac="L",
            pr="L",
            ui="N",
            s="U",
            c="H",
            i="N",
            a="N",
            justifications={"AV": "Remote API"},
            require_justifications=True,
        )


def test_cvss_calculator_ui_saves_score_and_justifications_to_finding(client, test_app):
    target = create_target(
        name="CVSS Lab",
        base_url="http://127.0.0.1:5001",
        authorization_confirmed=True,
    )
    ep = create_endpoint(
        target_id=target.id,
        endpoint_url="/api/vulnerable/profile",
        http_method="GET",
        parameter_name="userId",
    )
    finding = Finding(
        endpoint_id=ep.id,
        title="Sample IDOR Finding",
        vulnerability_type="Confirmed IDOR/BOLA",
        severity="Medium",
        description="Pending scoring.",
    )
    db.session.add(finding)
    db.session.commit()

    page = client.get(f"/cvss-calculator?finding_id={finding.id}").get_data(as_text=True)
    csrf = _extract_csrf(page)

    resp = client.post(
        "/cvss-calculator",
        data={
            "csrf_token": csrf,
            "finding_id": str(finding.id),
            "action": "save_to_finding",
            "AV": "N",
            "AC": "L",
            "PR": "L",
            "UI": "N",
            "S": "U",
            "C": "H",
            "I": "H",
            "A": "N",
            "just_AV": "API exposed on HTTP network.",
            "just_AC": "Direct ID replacement.",
            "just_PR": "Requires standard test user token.",
            "just_UI": "No victim interaction needed.",
            "just_S": "Same authorization scope.",
            "just_C": "Reads Account B private PII.",
            "just_I": "Can overwrite Account B profile.",
            "just_A": "No denial of service.",
        },
        follow_redirects=True,
    )
    assert resp.status_code == 200
    db.session.refresh(finding)
    assert finding.cvss_score == 8.1
    assert finding.severity == "High"
    assert finding.cvss_vector == "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"
    assert "Reads Account B private PII." in finding.cvss_justification

    parsed = parse_cvss_vector(finding.cvss_vector)
    assert parsed["I"] == "H"
