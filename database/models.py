"""SQLAlchemy database models for the IDOR/BOLA Vulnerability Assessment Platform."""

from __future__ import annotations

from datetime import datetime, timezone

from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()


def utc_now() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


class Target(db.Model):
    """Authorized target application and API base configuration."""

    __tablename__ = "targets"

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), nullable=False)
    app_url = db.Column(db.String(255), nullable=True)
    base_url = db.Column(db.String(255), nullable=False)
    timeout_seconds = db.Column(db.Integer, nullable=False, default=10)
    environment_type = db.Column(db.String(50), nullable=False, default="localhost")
    authorized_scope_notes = db.Column(db.Text, nullable=True)
    authorization_confirmed = db.Column(db.Boolean, nullable=False, default=False)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)
    updated_at = db.Column(
        db.DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now
    )

    endpoints = db.relationship(
        "Endpoint", back_populates="target", cascade="all, delete-orphan", lazy=True
    )
    test_accounts = db.relationship(
        "TestAccount", back_populates="target", cascade="all, delete-orphan", lazy=True
    )
    test_runs = db.relationship(
        "TestRun", back_populates="target", cascade="all, delete-orphan", lazy=True
    )

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "app_url": self.app_url,
            "base_url": self.base_url,
            "timeout_seconds": self.timeout_seconds,
            "environment_type": self.environment_type,
            "authorized_scope_notes": self.authorized_scope_notes,
            "authorization_confirmed": self.authorization_confirmed,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class TestAccount(db.Model):
    """Authorized synthetic test account credentials (stored encrypted)."""

    __test__ = False
    __tablename__ = "test_accounts"

    id = db.Column(db.Integer, primary_key=True)
    target_id = db.Column(
        db.Integer, db.ForeignKey("targets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    label = db.Column(db.String(80), nullable=False)
    expected_owner_id = db.Column(db.String(120), nullable=True)
    auth_type = db.Column(db.String(30), nullable=False, default="bearer")
    header_name = db.Column(db.String(80), nullable=False, default="Authorization")
    encrypted_credential = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)

    target = db.relationship("Target", back_populates="test_accounts")


class Endpoint(db.Model):
    """API endpoint inventory record."""

    __tablename__ = "endpoints"

    id = db.Column(db.Integer, primary_key=True)
    target_id = db.Column(
        db.Integer, db.ForeignKey("targets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    endpoint_url = db.Column(db.String(512), nullable=False)
    http_method = db.Column(db.String(10), nullable=False, default="GET")
    parameter_name = db.Column(db.String(120), nullable=True)
    query_params_json = db.Column(db.Text, nullable=False, default="{}")
    path_params_json = db.Column(db.Text, nullable=False, default="{}")
    headers_json = db.Column(db.Text, nullable=False, default="{}")
    request_body = db.Column(db.Text, nullable=True)
    category = db.Column(db.String(80), nullable=False, default="General")
    description = db.Column(db.Text, nullable=True)
    test_ids_csv = db.Column(db.String(255), nullable=True)
    access_policy = db.Column(db.String(80), nullable=False, default="owner_only")
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)

    target = db.relationship("Target", back_populates="endpoints")
    test_runs = db.relationship(
        "TestRun", back_populates="endpoint", cascade="all, delete-orphan", lazy=True
    )
    findings = db.relationship(
        "Finding", back_populates="endpoint", cascade="all, delete-orphan", lazy=True
    )


class TestRun(db.Model):
    """Execution record for a controlled assessment run."""

    __test__ = False
    __tablename__ = "test_runs"

    id = db.Column(db.Integer, primary_key=True)
    target_id = db.Column(
        db.Integer, db.ForeignKey("targets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    endpoint_id = db.Column(
        db.Integer, db.ForeignKey("endpoints.id", ondelete="CASCADE"), nullable=False, index=True
    )
    test_type = db.Column(db.String(60), nullable=False)
    status = db.Column(db.String(30), nullable=False, default="pending", index=True)
    notes = db.Column(db.Text, nullable=True)
    started_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)
    completed_at = db.Column(db.DateTime(timezone=True), nullable=True)

    target = db.relationship("Target", back_populates="test_runs")
    endpoint = db.relationship("Endpoint", back_populates="test_runs")
    results = db.relationship(
        "TestResult", back_populates="test_run", cascade="all, delete-orphan", lazy=True
    )
    findings = db.relationship("Finding", back_populates="test_run", lazy=True)


class TestResult(db.Model):
    """Individual HTTP test request outcome and analysis metadata."""

    __test__ = False
    __tablename__ = "test_results"

    id = db.Column(db.Integer, primary_key=True)
    test_run_id = db.Column(
        db.Integer, db.ForeignKey("test_runs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    test_identity = db.Column(db.String(80), nullable=False)
    object_id = db.Column(db.String(120), nullable=True)
    request_url = db.Column(db.String(512), nullable=True)
    http_method = db.Column(db.String(10), nullable=False, default="GET")
    response_status = db.Column(db.Integer, nullable=True)
    response_time = db.Column(db.Float, nullable=True)
    response_size = db.Column(db.Integer, nullable=True)
    content_type = db.Column(db.String(120), nullable=True)
    result_classification = db.Column(db.String(80), nullable=False, index=True)
    analysis_summary = db.Column(db.Text, nullable=True)
    evidence_reference = db.Column(db.String(255), nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)

    test_run = db.relationship("TestRun", back_populates="results")


class Finding(db.Model):
    """Assessed vulnerability or security observation derived from evidence."""

    __tablename__ = "findings"

    id = db.Column(db.Integer, primary_key=True)
    endpoint_id = db.Column(
        db.Integer, db.ForeignKey("endpoints.id", ondelete="CASCADE"), nullable=False, index=True
    )
    test_run_id = db.Column(
        db.Integer, db.ForeignKey("test_runs.id", ondelete="SET NULL"), nullable=True, index=True
    )
    title = db.Column(db.String(200), nullable=False)
    vulnerability_type = db.Column(db.String(80), nullable=False, index=True)
    severity = db.Column(db.String(30), nullable=False, index=True)
    http_method = db.Column(db.String(10), nullable=True)
    parameter_name = db.Column(db.String(120), nullable=True)
    test_account = db.Column(db.String(80), nullable=True)
    expected_owner = db.Column(db.String(120), nullable=True)
    actual_owner = db.Column(db.String(120), nullable=True)
    http_status_code = db.Column(db.Integer, nullable=True)
    description = db.Column(db.Text, nullable=False)
    evidence = db.Column(db.Text, nullable=True)
    reproduction_steps = db.Column(db.Text, nullable=True)
    impact = db.Column(db.Text, nullable=True)
    remediation = db.Column(db.Text, nullable=True)
    cvss_score = db.Column(db.Float, nullable=True)
    cvss_vector = db.Column(db.String(120), nullable=True)
    cvss_justification = db.Column(db.Text, nullable=True)
    verification_status = db.Column(
        db.String(40), nullable=False, default="Unverified", index=True
    )
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)

    endpoint = db.relationship("Endpoint", back_populates="findings")
    test_run = db.relationship("TestRun", back_populates="findings")
