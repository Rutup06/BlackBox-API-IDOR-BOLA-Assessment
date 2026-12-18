"""Database initialization and dashboard query helpers."""

from __future__ import annotations

from sqlalchemy import func

from database.models import Endpoint, Finding, Target, TestResult, TestRun, db

SEVERITY_LEVELS = ("Critical", "High", "Medium", "Low", "Informational")


def init_db(app) -> None:
    """Bind SQLAlchemy to the Flask app and create database tables if missing."""
    db.init_app(app)
    with app.app_context():
        db.create_all()


def get_dashboard_stats() -> dict[str, int]:
    """Return real-time assessment counters queried directly from SQLite."""
    total_targets = db.session.query(func.count(Target.id)).scalar() or 0
    total_endpoints = db.session.query(func.count(Endpoint.id)).scalar() or 0
    total_requests = db.session.query(func.count(TestResult.id)).scalar() or 0
    tests_completed = (
        db.session.query(func.count(TestRun.id))
        .filter(TestRun.status == "completed")
        .scalar()
        or 0
    )
    confirmed_findings = (
        db.session.query(func.count(Finding.id))
        .filter(Finding.vulnerability_type == "Confirmed IDOR/BOLA")
        .scalar()
        or 0
    )
    potential_findings = (
        db.session.query(func.count(Finding.id))
        .filter(
            Finding.vulnerability_type.in_(
                ["Potential IDOR/BOLA", "Authentication weakness", "Sensitive data exposure"]
            )
        )
        .scalar()
        or 0
    )
    inconclusive_tests = (
        db.session.query(func.count(TestResult.id))
        .filter(TestResult.result_classification == "Inconclusive")
        .scalar()
        or 0
    )

    return {
        "total_targets": total_targets,
        "total_endpoints": total_endpoints,
        "total_requests": total_requests,
        "tests_completed": tests_completed,
        "confirmed_findings": confirmed_findings,
        "potential_findings": potential_findings,
        "inconclusive_tests": inconclusive_tests,
    }


def get_dashboard_charts() -> dict:
    """Return Chart.js datasets derived exclusively from stored SQLite records."""
    severity_counts = {level: 0 for level in SEVERITY_LEVELS}
    severity_rows = (
        db.session.query(Finding.severity, func.count(Finding.id))
        .group_by(Finding.severity)
        .all()
    )
    for severity, count in severity_rows:
        if severity in severity_counts:
            severity_counts[severity] = count

    result_rows = (
        db.session.query(TestResult.result_classification, func.count(TestResult.id))
        .group_by(TestResult.result_classification)
        .all()
    )
    result_distribution = {label: count for label, count in result_rows}

    total_endpoints = db.session.query(func.count(Endpoint.id)).scalar() or 0
    tested_endpoints = (
        db.session.query(func.count(func.distinct(TestRun.endpoint_id)))
        .filter(TestRun.status == "completed")
        .scalar()
        or 0
    )
    untested_endpoints = max(0, total_endpoints - tested_endpoints)

    recent_runs = TestRun.query.order_by(TestRun.started_at.desc()).limit(7).all()
    activity_labels = [
        f"Run #{run.id} ({run.test_type})" for run in reversed(recent_runs)
    ]
    activity_counts = [len(run.results) for run in reversed(recent_runs)]

    return {
        "severity_distribution": severity_counts,
        "result_distribution": result_distribution,
        "endpoint_testing_status": {
            "Tested": tested_endpoints,
            "Untested": untested_endpoints,
        },
        "recent_activity": {
            "labels": activity_labels,
            "counts": activity_counts,
        },
    }


def get_recent_findings(limit: int = 5) -> list[Finding]:
    """Fetch the most recent vulnerability findings."""
    return Finding.query.order_by(Finding.created_at.desc()).limit(limit).all()


def get_recent_test_runs(limit: int = 5) -> list[TestRun]:
    """Fetch the most recent test execution runs."""
    return TestRun.query.order_by(TestRun.started_at.desc()).limit(limit).all()
