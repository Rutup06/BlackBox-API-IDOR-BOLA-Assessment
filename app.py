"""Flask application factory and routes for the IDOR/BOLA Assessment Platform."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Type

from flask import Flask, Response, flash, jsonify, redirect, render_template, request, send_from_directory, url_for
from flask_wtf.csrf import CSRFProtect
from sqlalchemy import or_

from config import Config
from database.db_manager import (
    get_dashboard_charts,
    get_dashboard_stats,
    get_recent_findings,
    get_recent_test_runs,
    init_db,
)
from database.models import Endpoint, Finding, TestRun, db
from modules.authentication_tester import run_auth_comparison_test
from modules.curl_generator import generate_finding_curl_commands
from modules.cvss_calculator import (
    CVSS_METRIC_DEFINITIONS,
    METRIC_ORDER,
    calculate_cvss_31,
    parse_cvss_vector,
)
from modules.endpoint_manager import (
    ALLOWED_CATEGORIES,
    ALLOWED_HTTP_METHODS,
    ValidationError,
    create_endpoint,
    create_target,
    delete_endpoint,
    delete_target,
    import_endpoints_from_content,
    list_targets,
    search_endpoints,
    update_endpoint,
    update_target,
)
from modules.parameter_tester import run_parameter_idor_test
from modules.postman_generator import build_postman_collection
from modules.report_generator import (
    generate_assessment_reports,
    generate_disclosure_reports,
    list_generated_reports,
)
from modules.request_tester import (
    create_test_account,
    delete_test_account,
    list_test_accounts,
    load_evidence_payload,
    run_single_request_test,
)
from modules.security_utils import SecretRedactingFilter, mask_headers
from modules.vulnerability_detector import (
    VALID_SEVERITIES,
    VALID_VERIFICATION_STATUSES,
    VALID_VULN_TYPES,
    evaluate_test_run_findings,
)

csrf = CSRFProtect()


def _configure_logging(app: Flask) -> None:
    """Attach secret-redacting filter to application and root loggers."""
    redactor = SecretRedactingFilter()
    app.logger.addFilter(redactor)
    root_logger = logging.getLogger()
    root_logger.addFilter(redactor)
    if not app.logger.handlers:
        logging.basicConfig(level=logging.INFO)


def create_app(config_class: Type[Config] = Config) -> Flask:
    """Create and configure the Flask application instance."""
    app = Flask(__name__, instance_relative_config=True)
    app.config.from_object(config_class)

    _configure_logging(app)
    csrf.init_app(app)
    init_db(app)

    @app.after_request
    def apply_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self' https://cdn.jsdelivr.net; "
            "style-src 'self' https://cdn.jsdelivr.net 'unsafe-inline'; "
            "font-src 'self' https://cdn.jsdelivr.net; "
            "img-src 'self' data:; "
            "connect-src 'self';"
        )
        return response

    @app.route("/")
    def dashboard():
        stats = get_dashboard_stats()
        charts = get_dashboard_charts()
        recent_findings = get_recent_findings(limit=5)
        recent_runs = get_recent_test_runs(limit=5)
        return render_template(
            "index.html",
            active_page="dashboard",
            stats=stats,
            charts=charts,
            recent_findings=recent_findings,
            recent_runs=recent_runs,
        )

    @app.route("/api/dashboard/metrics")
    def dashboard_metrics():
        return jsonify(
            {
                "stats": get_dashboard_stats(),
                "charts": get_dashboard_charts(),
            }
        )

    # --- Phase 2: Target Configuration & API Endpoint Management ---
    @app.route("/targets", methods=["GET", "POST"])
    def targets_view():
        if request.method == "POST":
            try:
                create_target(
                    name=request.form.get("name", ""),
                    app_url=request.form.get("app_url", ""),
                    base_url=request.form.get("base_url", ""),
                    timeout_seconds=request.form.get("timeout_seconds", 10),
                    environment_type=request.form.get("environment_type", "localhost"),
                    authorized_scope_notes=request.form.get("authorized_scope_notes", ""),
                    authorization_confirmed=request.form.get("authorization_confirmed") == "1",
                    allow_private_lab=app.config["ALLOW_PRIVATE_LAB_TARGETS"],
                )
                flash("Target configuration saved.", "success")
            except ValidationError as exc:
                flash(str(exc), "danger")
            return redirect(url_for("targets_view"))

        targets = list_targets()
        accounts = list_test_accounts()
        return render_template(
            "targets.html",
            active_page="targets",
            targets=targets,
            accounts=accounts,
        )

    @app.route("/targets/<int:target_id>/update", methods=["POST"])
    def update_target_route(target_id: int):
        try:
            update_target(
                target_id,
                name=request.form.get("name", ""),
                app_url=request.form.get("app_url", ""),
                base_url=request.form.get("base_url", ""),
                timeout_seconds=request.form.get("timeout_seconds", 10),
                environment_type=request.form.get("environment_type", "localhost"),
                authorized_scope_notes=request.form.get("authorized_scope_notes", ""),
                authorization_confirmed=request.form.get("authorization_confirmed") == "1",
                allow_private_lab=app.config["ALLOW_PRIVATE_LAB_TARGETS"],
            )
            flash("Target configuration updated.", "success")
        except ValidationError as exc:
            flash(str(exc), "danger")
        return redirect(url_for("targets_view"))

    @app.route("/targets/<int:target_id>/delete", methods=["POST"])
    def delete_target_route(target_id: int):
        if delete_target(target_id):
            flash("Target deleted.", "info")
        else:
            flash("Target not found.", "warning")
        return redirect(url_for("targets_view"))

    @app.route("/endpoints", methods=["GET", "POST"])
    def endpoints_view():
        if request.method == "POST":
            try:
                target_id = int(request.form.get("target_id", "0"))
            except ValueError:
                flash("Please select a valid target.", "danger")
                return redirect(url_for("endpoints_view"))

            try:
                create_endpoint(
                    target_id=target_id,
                    endpoint_url=request.form.get("endpoint_url", ""),
                    http_method=request.form.get("http_method", "GET"),
                    parameter_name=request.form.get("parameter_name", ""),
                    query_params=request.form.get("query_params", ""),
                    path_params=request.form.get("path_params", ""),
                    headers=request.form.get("headers", ""),
                    request_body=request.form.get("request_body", ""),
                    category=request.form.get("category", "General"),
                    description=request.form.get("description", ""),
                    test_ids=request.form.get("test_ids", ""),
                    access_policy=request.form.get("access_policy", "owner_only"),
                    max_test_ids=app.config["MAX_TEST_IDS_PER_RUN"],
                    allow_private_lab=app.config["ALLOW_PRIVATE_LAB_TARGETS"],
                )
                flash("API endpoint added to inventory.", "success")
            except ValidationError as exc:
                flash(str(exc), "danger")
            return redirect(url_for("endpoints_view"))

        search_query = request.args.get("q", "").strip()
        raw_target_id = request.args.get("target_id", "").strip()
        selected_target_id = int(raw_target_id) if raw_target_id.isdigit() else None
        selected_method = request.args.get("http_method", "").strip().upper()

        targets = list_targets()
        endpoints = search_endpoints(
            query=search_query,
            target_id=selected_target_id,
            http_method=selected_method,
        )
        masked_headers_map = {}
        for ep in endpoints:
            try:
                raw_hdrs = json.loads(ep.headers_json or "{}")
                masked_headers_map[ep.id] = json.dumps(mask_headers(raw_hdrs))
            except (json.JSONDecodeError, TypeError):
                masked_headers_map[ep.id] = "{}"

        return render_template(
            "endpoints.html",
            active_page="endpoints",
            targets=targets,
            endpoints=endpoints,
            masked_headers_map=masked_headers_map,
            allowed_methods=ALLOWED_HTTP_METHODS,
            allowed_categories=ALLOWED_CATEGORIES,
            max_test_ids=app.config["MAX_TEST_IDS_PER_RUN"],
            search_query=search_query,
            selected_target_id=selected_target_id,
            selected_method=selected_method,
        )

    @app.route("/endpoints/<int:endpoint_id>/update", methods=["POST"])
    def update_endpoint_route(endpoint_id: int):
        try:
            target_id = int(request.form.get("target_id", "0"))
        except ValueError:
            flash("Please select a valid target.", "danger")
            return redirect(url_for("endpoints_view"))

        try:
            update_endpoint(
                endpoint_id,
                target_id=target_id,
                endpoint_url=request.form.get("endpoint_url", ""),
                http_method=request.form.get("http_method", "GET"),
                parameter_name=request.form.get("parameter_name", ""),
                query_params=request.form.get("query_params", ""),
                path_params=request.form.get("path_params", ""),
                headers=request.form.get("headers", ""),
                request_body=request.form.get("request_body", ""),
                category=request.form.get("category", "General"),
                description=request.form.get("description", ""),
                test_ids=request.form.get("test_ids", ""),
                access_policy=request.form.get("access_policy", "owner_only"),
                max_test_ids=app.config["MAX_TEST_IDS_PER_RUN"],
                allow_private_lab=app.config["ALLOW_PRIVATE_LAB_TARGETS"],
            )
            flash("Endpoint updated.", "success")
        except ValidationError as exc:
            flash(str(exc), "danger")
        return redirect(url_for("endpoints_view"))

    @app.route("/endpoints/<int:endpoint_id>/delete", methods=["POST"])
    def delete_endpoint_route(endpoint_id: int):
        if delete_endpoint(endpoint_id):
            flash("Endpoint removed from inventory.", "info")
        else:
            flash("Endpoint not found.", "warning")
        return redirect(url_for("endpoints_view"))

    @app.route("/endpoints/import", methods=["POST"])
    def import_endpoints_route():
        try:
            target_id = int(request.form.get("target_id", "0"))
        except ValueError:
            flash("Please select a valid target before importing.", "danger")
            return redirect(url_for("endpoints_view"))

        uploaded = request.files.get("file")
        if uploaded is None or not uploaded.filename:
            flash("Please choose a .json or .csv file to import.", "danger")
            return redirect(url_for("endpoints_view"))

        try:
            content = uploaded.read().decode("utf-8")
        except UnicodeDecodeError:
            flash("Uploaded file must be UTF-8 encoded text.", "danger")
            return redirect(url_for("endpoints_view"))

        try:
            summary = import_endpoints_from_content(
                target_id=target_id,
                filename=uploaded.filename,
                raw_content=content,
                max_test_ids=app.config["MAX_TEST_IDS_PER_RUN"],
                allow_private_lab=app.config["ALLOW_PRIVATE_LAB_TARGETS"],
            )
            msg = f"Imported {summary['imported']} endpoint(s)."
            if summary["errors"]:
                msg += f" Skipped {len(summary['errors'])} row(s): {summary['errors'][0]}"
                flash(msg, "warning")
            else:
                flash(msg, "success")
        except ValidationError as exc:
            flash(str(exc), "danger")

        return redirect(url_for("endpoints_view"))

    # --- Phase 3: Encrypted Test Accounts & Controlled Request Testing Engine ---
    @app.route("/accounts", methods=["POST"])
    def create_account_route():
        try:
            target_id = int(request.form.get("target_id", "0"))
        except ValueError:
            flash("Please select a valid target for the test account.", "danger")
            return redirect(url_for("targets_view"))

        try:
            create_test_account(
                target_id=target_id,
                label=request.form.get("label", ""),
                expected_owner_id=request.form.get("expected_owner_id", ""),
                auth_type=request.form.get("auth_type", "bearer"),
                credential_plaintext=request.form.get("credential", ""),
                header_name=request.form.get("header_name", "Authorization"),
                fernet_key=app.config["CREDENTIAL_ENCRYPTION_KEY"],
            )
            flash("Authorized test account stored with encrypted credentials.", "success")
        except ValidationError as exc:
            flash(str(exc), "danger")
        return redirect(url_for("targets_view"))

    @app.route("/accounts/<int:account_id>/delete", methods=["POST"])
    def delete_account_route(account_id: int):
        if delete_test_account(account_id):
            flash("Test account deleted.", "info")
        else:
            flash("Test account not found.", "warning")
        return redirect(url_for("targets_view"))

    @app.route("/testing/requests", methods=["GET", "POST"])
    def request_testing_view():
        if request.method == "POST":
            if request.form.get("confirm_execution") != "1":
                flash(
                    "Please confirm explicit target authorization before sending a test request.",
                    "danger",
                )
                return redirect(url_for("request_testing_view"))

            try:
                endpoint_id = int(request.form.get("endpoint_id", "0"))
            except ValueError:
                flash("Please select a valid endpoint.", "danger")
                return redirect(url_for("request_testing_view"))

            raw_account_id = request.form.get("test_account_id", "").strip()
            account_id = int(raw_account_id) if raw_account_id.isdigit() else None

            try:
                test_run, result = run_single_request_test(
                    endpoint_id=endpoint_id,
                    test_account_id=account_id,
                    fernet_key=app.config["CREDENTIAL_ENCRYPTION_KEY"],
                    evidence_dir=app.config["EVIDENCE_DIR"],
                    query_override_raw=request.form.get("query_override", ""),
                    body_override_raw=request.form.get("body_override", ""),
                    object_id=request.form.get("object_id", "").strip() or None,
                    allow_destructive=request.form.get("allow_destructive") == "1",
                    allow_private_lab=app.config["ALLOW_PRIVATE_LAB_TARGETS"],
                )
                if result.response_status is not None:
                    flash(
                        f"Request completed with HTTP {result.response_status} ({result.result_classification}).",
                        "success",
                    )
                else:
                    flash(
                        result.analysis_summary or "Request finished with transport error.",
                        "warning",
                    )
                return redirect(url_for("test_run_detail_view", run_id=test_run.id))
            except ValidationError as exc:
                flash(str(exc), "danger")
                return redirect(url_for("request_testing_view", endpoint_id=endpoint_id))

        raw_ep = request.args.get("endpoint_id", "").strip()
        selected_endpoint_id = int(raw_ep) if raw_ep.isdigit() else None
        endpoints = Endpoint.query.order_by(Endpoint.created_at.desc()).all()
        accounts = list_test_accounts()
        recent_runs = get_recent_test_runs(limit=8)
        return render_template(
            "testing.html",
            active_page="endpoints",
            endpoints=endpoints,
            accounts=accounts,
            recent_runs=recent_runs,
            selected_endpoint_id=selected_endpoint_id,
        )

    @app.route("/results")
    def results_list_view():
        runs = TestRun.query.order_by(TestRun.started_at.desc()).all()
        return render_template(
            "results.html",
            active_page="dashboard",
            selected_run=None,
            runs=runs,
            result_entries=[],
        )

    @app.route("/results/<int:run_id>")
    def test_run_detail_view(run_id: int):
        test_run = db.session.get(TestRun, run_id)
        if test_run is None:
            flash("Test run not found.", "warning")
            return redirect(url_for("results_list_view"))

        result_entries = []
        for res in test_run.results:
            evidence = load_evidence_payload(app.config["EVIDENCE_DIR"], res.evidence_reference)
            headers_obj = {}
            if evidence:
                headers_obj = {
                    "request_headers_masked": evidence.get("request_headers_masked", {}),
                    "response_headers_masked": evidence.get("response_headers_masked", {}),
                }
            result_entries.append(
                {
                    "result": res,
                    "evidence": evidence,
                    "headers_pretty": json.dumps(headers_obj, indent=2),
                }
            )

        run_findings = Finding.query.filter_by(test_run_id=test_run.id).order_by(Finding.created_at.desc()).all()
        return render_template(
            "results.html",
            active_page="dashboard",
            selected_run=test_run,
            runs=[],
            result_entries=result_entries,
            run_findings=run_findings,
        )

    @app.route("/results/<int:run_id>/analyze", methods=["POST"])
    def analyze_run_route(run_id: int):
        test_run = db.session.get(TestRun, run_id)
        if test_run is None:
            flash("Test run not found.", "warning")
            return redirect(url_for("results_list_view"))

        created = evaluate_test_run_findings(
            test_run=test_run,
            evidence_dir=app.config["EVIDENCE_DIR"],
        )
        flash(f"Vulnerability analysis completed: {len(created)} finding(s) recorded.", "info")
        return redirect(url_for("test_run_detail_view", run_id=test_run.id))

    @app.route("/settings")
    def settings_view():
        safe_limits = {
            "MAX_TEST_IDS_PER_RUN": app.config["MAX_TEST_IDS_PER_RUN"],
            "DEFAULT_REQUEST_TIMEOUT": app.config["DEFAULT_REQUEST_TIMEOUT"],
            "DEFAULT_REQUEST_DELAY": app.config["DEFAULT_REQUEST_DELAY"],
            "MAX_CONSECUTIVE_ERRORS": app.config["MAX_CONSECUTIVE_ERRORS"],
            "ALLOW_PRIVATE_LAB_TARGETS": app.config["ALLOW_PRIVATE_LAB_TARGETS"],
            "WTF_CSRF_ENABLED": app.config["WTF_CSRF_ENABLED"],
        }
        return render_template(
            "settings.html",
            active_page="settings",
            safe_limits=safe_limits,
        )

    # --- Phase 4: Controlled URL Parameter Manipulation & IDOR Testing ---
    @app.route("/testing/parameters", methods=["GET", "POST"])
    def parameter_testing_view():
        if request.method == "POST":
            if request.form.get("confirm_execution") != "1":
                flash("Please confirm authorization before starting parameter testing.", "danger")
                return redirect(url_for("parameter_testing_view"))

            try:
                endpoint_id = int(request.form.get("endpoint_id", "0"))
            except ValueError:
                flash("Please select a valid endpoint.", "danger")
                return redirect(url_for("parameter_testing_view"))

            raw_a = request.form.get("account_a_id", "").strip()
            raw_b = request.form.get("account_b_id", "").strip()
            acct_a_id = int(raw_a) if raw_a.isdigit() else None
            acct_b_id = int(raw_b) if raw_b.isdigit() else None

            try:
                test_run, results = run_parameter_idor_test(
                    endpoint_id=endpoint_id,
                    parameter_name=request.form.get("parameter_name", ""),
                    test_ids_raw=request.form.get("test_ids", ""),
                    fernet_key=app.config["CREDENTIAL_ENCRYPTION_KEY"],
                    evidence_dir=app.config["EVIDENCE_DIR"],
                    account_a_id=acct_a_id,
                    account_b_id=acct_b_id,
                    include_unauthenticated=request.form.get("include_unauthenticated") == "1",
                    param_location=request.form.get("param_location", "auto"),
                    request_delay=request.form.get(
                        "request_delay", app.config["DEFAULT_REQUEST_DELAY"]
                    ),
                    max_test_ids=app.config["MAX_TEST_IDS_PER_RUN"],
                    max_consecutive_errors=app.config["MAX_CONSECUTIVE_ERRORS"],
                    allow_destructive=request.form.get("allow_destructive") == "1",
                    allow_private_lab=app.config["ALLOW_PRIVATE_LAB_TARGETS"],
                )
                generated = evaluate_test_run_findings(
                    test_run=test_run,
                    evidence_dir=app.config["EVIDENCE_DIR"],
                )
                flash(
                    f"Parameter test run #{test_run.id} finished ({test_run.status}) with {len(results)} request(s) and {len(generated)} finding(s).",
                    "success" if test_run.status == "completed" else "warning",
                )
                return redirect(url_for("test_run_detail_view", run_id=test_run.id))
            except ValidationError as exc:
                flash(str(exc), "danger")
                return redirect(url_for("parameter_testing_view"))

        endpoints = Endpoint.query.order_by(Endpoint.created_at.desc()).all()
        accounts = list_test_accounts()
        recent_runs = (
            TestRun.query.filter_by(test_type="parameter_idor")
            .order_by(TestRun.started_at.desc())
            .limit(8)
            .all()
        )
        return render_template(
            "parameter_testing.html",
            active_page="parameter_testing",
            endpoints=endpoints,
            accounts=accounts,
            recent_runs=recent_runs,
            max_test_ids=app.config["MAX_TEST_IDS_PER_RUN"],
            default_delay=app.config["DEFAULT_REQUEST_DELAY"],
            max_errors=app.config["MAX_CONSECUTIVE_ERRORS"],
        )

    # --- Phase 5: Authentication & Authorization Boundary Comparison ---
    @app.route("/testing/auth", methods=["GET", "POST"])
    def auth_testing_view():
        if request.method == "POST":
            if request.form.get("confirm_execution") != "1":
                flash("Please confirm authorization before starting authentication comparison.", "danger")
                return redirect(url_for("auth_testing_view"))

            try:
                endpoint_id = int(request.form.get("endpoint_id", "0"))
                account_a_id = int(request.form.get("account_a_id", "0"))
                account_b_id = int(request.form.get("account_b_id", "0"))
            except ValueError:
                flash("Please select a valid endpoint, Account A, and Account B.", "danger")
                return redirect(url_for("auth_testing_view"))

            try:
                test_run, results = run_auth_comparison_test(
                    endpoint_id=endpoint_id,
                    account_a_id=account_a_id,
                    account_b_id=account_b_id,
                    fernet_key=app.config["CREDENTIAL_ENCRYPTION_KEY"],
                    evidence_dir=app.config["EVIDENCE_DIR"],
                    parameter_name=request.form.get("parameter_name", ""),
                    object_a_id=request.form.get("object_a_id", ""),
                    object_b_id=request.form.get("object_b_id", ""),
                    param_location=request.form.get("param_location", "auto"),
                    include_unauthenticated=request.form.get("include_unauthenticated") == "1",
                    request_delay=request.form.get(
                        "request_delay", app.config["DEFAULT_REQUEST_DELAY"]
                    ),
                    max_consecutive_errors=app.config["MAX_CONSECUTIVE_ERRORS"],
                    allow_destructive=request.form.get("allow_destructive") == "1",
                    allow_private_lab=app.config["ALLOW_PRIVATE_LAB_TARGETS"],
                )
                generated = evaluate_test_run_findings(
                    test_run=test_run,
                    evidence_dir=app.config["EVIDENCE_DIR"],
                )
                flash(
                    f"Auth comparison run #{test_run.id} finished ({test_run.status}) with {len(results)} boundary check(s) and {len(generated)} finding(s).",
                    "success" if test_run.status == "completed" else "warning",
                )
                return redirect(url_for("test_run_detail_view", run_id=test_run.id))
            except ValidationError as exc:
                flash(str(exc), "danger")
                return redirect(url_for("auth_testing_view"))

        endpoints = Endpoint.query.order_by(Endpoint.created_at.desc()).all()
        accounts = list_test_accounts()
        recent_runs = (
            TestRun.query.filter_by(test_type="auth_comparison")
            .order_by(TestRun.started_at.desc())
            .limit(8)
            .all()
        )
        return render_template(
            "auth_testing.html",
            active_page="auth_testing",
            endpoints=endpoints,
            accounts=accounts,
            recent_runs=recent_runs,
            default_delay=app.config["DEFAULT_REQUEST_DELAY"],
        )

    # --- Phase 7: Vulnerability Findings Management ---
    @app.route("/findings")
    def findings_view():
        search_query = request.args.get("q", "").strip()
        selected_severity = request.args.get("severity", "").strip()
        selected_type = request.args.get("vulnerability_type", "").strip()

        q = Finding.query.outerjoin(Endpoint, Finding.endpoint_id == Endpoint.id)
        if selected_severity in VALID_SEVERITIES:
            q = q.filter(Finding.severity == selected_severity)
        if selected_type in VALID_VULN_TYPES:
            q = q.filter(Finding.vulnerability_type == selected_type)
        if search_query:
            pattern = f"%{search_query}%"
            q = q.filter(
                or_(
                    Finding.title.ilike(pattern),
                    Finding.description.ilike(pattern),
                    Finding.parameter_name.ilike(pattern),
                    Endpoint.endpoint_url.ilike(pattern),
                )
            )

        findings = q.order_by(Finding.created_at.desc()).all()
        curl_map = {f.id: generate_finding_curl_commands(f) for f in findings}
        return render_template(
            "findings.html",
            active_page="findings",
            findings=findings,
            curl_map=curl_map,
            severities=VALID_SEVERITIES,
            vuln_types=VALID_VULN_TYPES,
            verification_statuses=VALID_VERIFICATION_STATUSES,
            search_query=search_query,
            selected_severity=selected_severity,
            selected_type=selected_type,
        )

    @app.route("/findings/<int:finding_id>/disclosure-report", methods=["POST"])
    def generate_finding_disclosure_route(finding_id: int):
        try:
            paths = generate_disclosure_reports(
                reports_dir=app.config["REPORTS_DIR"],
                finding_id=finding_id,
                report_format="both",
                filename_prefix=f"disclosure_finding_{finding_id}",
            )
            flash(f"Generated Responsible Disclosure Report: {', '.join(p.name for p in paths)}", "success")
        except ValidationError as exc:
            flash(str(exc), "danger")
            return redirect(url_for("findings_view"))
        return redirect(url_for("reports_view"))

    @app.route("/cvss-calculator", methods=["GET", "POST"])
    def cvss_calculator_view():
        findings = Finding.query.order_by(Finding.created_at.desc()).all()
        raw_fid = (
            request.form.get("finding_id", "").strip()
            if request.method == "POST"
            else request.args.get("finding_id", "").strip()
        )
        selected_finding = db.session.get(Finding, int(raw_fid)) if raw_fid.isdigit() else None

        if request.method == "POST":
            selections = {code: request.form.get(code, "N") for code in METRIC_ORDER}
            justifications = {
                code: request.form.get(f"just_{code}", "").strip() for code in METRIC_ORDER
            }
            action = request.form.get("action", "calculate")
            try:
                result = calculate_cvss_31(
                    av=selections["AV"],
                    ac=selections["AC"],
                    pr=selections["PR"],
                    ui=selections["UI"],
                    s=selections["S"],
                    c=selections["C"],
                    i=selections["I"],
                    a=selections["A"],
                    justifications=justifications,
                    require_justifications=True,
                )
                if action == "save_to_finding":
                    if selected_finding is None:
                        flash("Select a finding to save the CVSS 3.1 score.", "warning")
                    else:
                        selected_finding.cvss_score = result.base_score
                        selected_finding.cvss_vector = result.vector_string
                        selected_finding.severity = result.finding_severity
                        selected_finding.cvss_justification = (
                            f"CVSS 3.1 Metric Justification: {result.justification_summary}"
                        )
                        db.session.commit()
                        flash(
                            f"Saved CVSS 3.1 score ({result.base_score} / {result.severity}) to finding #{selected_finding.id}.",
                            "success",
                        )
                else:
                    flash(
                        f"Calculated CVSS 3.1 Base Score: {result.base_score} ({result.severity}).",
                        "info",
                    )
            except ValidationError as exc:
                flash(str(exc), "danger")
                result = calculate_cvss_31(
                    av=selections.get("AV", "N"),
                    ac=selections.get("AC", "L"),
                    pr=selections.get("PR", "L"),
                    ui=selections.get("UI", "N"),
                    s=selections.get("S", "U"),
                    c=selections.get("C", "H"),
                    i=selections.get("I", "N"),
                    a=selections.get("A", "N"),
                    justifications=justifications,
                )
        else:
            selections = (
                parse_cvss_vector(selected_finding.cvss_vector)
                if selected_finding and selected_finding.cvss_vector
                else {
                    "AV": "N",
                    "AC": "L",
                    "PR": "L",
                    "UI": "N",
                    "S": "U",
                    "C": "H",
                    "I": "N",
                    "A": "N",
                }
            )
            justifications = {
                code: CVSS_METRIC_DEFINITIONS[code]["options"][selections[code]][2]
                for code in METRIC_ORDER
            }
            result = calculate_cvss_31(
                av=selections["AV"],
                ac=selections["AC"],
                pr=selections["PR"],
                ui=selections["UI"],
                s=selections["S"],
                c=selections["C"],
                i=selections["I"],
                a=selections["A"],
                justifications=justifications,
            )

        return render_template(
            "cvss_calculator.html",
            active_page="cvss",
            findings=findings,
            selected_finding=selected_finding,
            metric_definitions=CVSS_METRIC_DEFINITIONS,
            metric_order=METRIC_ORDER,
            selections=selections,
            justifications=justifications,
            result=result,
        )

    @app.route("/findings/<int:finding_id>/status", methods=["POST"])
    def update_finding_status_route(finding_id: int):
        finding = db.session.get(Finding, finding_id)
        if finding is None:
            flash("Finding not found.", "warning")
            return redirect(url_for("findings_view"))

        new_status = request.form.get("verification_status", "").strip()
        if new_status not in VALID_VERIFICATION_STATUSES:
            flash("Invalid verification status.", "danger")
            return redirect(url_for("findings_view"))

        finding.verification_status = new_status
        db.session.commit()
        flash("Finding verification status updated.", "success")
        return redirect(url_for("findings_view"))

    @app.route("/findings/<int:finding_id>/delete", methods=["POST"])
    def delete_finding_route(finding_id: int):
        finding = db.session.get(Finding, finding_id)
        if finding is None:
            flash("Finding not found.", "warning")
        else:
            db.session.delete(finding)
            db.session.commit()
            flash("Finding deleted.", "info")
        return redirect(url_for("findings_view"))

    # --- Phase 8: Markdown & PDF Report Generation ---
    @app.route("/reports")
    def reports_view():
        targets = list_targets()
        endpoints = Endpoint.query.order_by(Endpoint.created_at.desc()).all()
        findings = Finding.query.order_by(Finding.created_at.desc()).all()
        reports = list_generated_reports(app.config["REPORTS_DIR"])
        return render_template(
            "reports.html",
            active_page="reports",
            targets=targets,
            endpoints=endpoints,
            findings=findings,
            reports=reports,
        )

    @app.route("/reports/disclosure/generate", methods=["POST"])
    def generate_disclosure_report_route():
        raw_fid = request.form.get("finding_id", "").strip()
        finding_id = int(raw_fid) if raw_fid.isdigit() else None
        try:
            paths = generate_disclosure_reports(
                reports_dir=app.config["REPORTS_DIR"],
                finding_id=finding_id,
                report_format=request.form.get("report_format", "both"),
                filename_prefix=request.form.get("filename_prefix", "responsible_disclosure"),
                assessor_name=request.form.get("assessor_name", "Security Research Intern"),
            )
            flash(f"Generated Responsible Disclosure Report(s): {', '.join(p.name for p in paths)}", "success")
        except ValidationError as exc:
            flash(str(exc), "danger")
        return redirect(url_for("reports_view"))

    @app.route("/reports/postman")
    def download_postman_collection_route():
        raw_tid = request.args.get("target_id", "").strip()
        raw_eid = request.args.get("endpoint_id", "").strip()
        target_id = int(raw_tid) if raw_tid.isdigit() else None
        endpoint_id = int(raw_eid) if raw_eid.isdigit() else None
        collection = build_postman_collection(target_id=target_id, endpoint_id=endpoint_id)
        payload = json.dumps(collection, indent=2)
        return Response(
            payload,
            mimetype="application/json",
            headers={
                "Content-Disposition": 'attachment; filename="idor_bola_postman_collection.json"'
            },
        )

    @app.route("/reports/generate", methods=["POST"])
    def generate_report_route():
        raw_target_id = request.form.get("target_id", "").strip()
        target_id = int(raw_target_id) if raw_target_id.isdigit() else None
        try:
            paths = generate_assessment_reports(
                reports_dir=app.config["REPORTS_DIR"],
                report_format=request.form.get("report_format", "both"),
                filename_prefix=request.form.get("filename_prefix", "api_assessment_report"),
                target_id=target_id,
                report_title=request.form.get(
                    "report_title", "Black-Box API IDOR/BOLA Security Assessment Report"
                ),
                assessor_name=request.form.get("assessor_name", "Security Assessment Analyst"),
            )
            names = ", ".join(p.name for p in paths)
            flash(f"Generated report(s): {names}", "success")
        except ValidationError as exc:
            flash(str(exc), "danger")
        return redirect(url_for("reports_view"))

    @app.route("/reports/download/<path:filename>")
    def download_report_route(filename: str):
        reports_dir = app.config["REPORTS_DIR"].resolve()
        safe_name = Path(filename).name
        candidate = (reports_dir / safe_name).resolve()
        if (
            reports_dir not in candidate.parents
            or not candidate.is_file()
            or candidate.suffix.lower() not in {".md", ".pdf"}
        ):
            flash("Requested report file was not found.", "warning")
            return redirect(url_for("reports_view"))
        return send_from_directory(reports_dir, safe_name, as_attachment=True)

    @app.route("/reports/<path:filename>/delete", methods=["POST"])
    def delete_report_route(filename: str):
        reports_dir = app.config["REPORTS_DIR"].resolve()
        safe_name = Path(filename).name
        candidate = (reports_dir / safe_name).resolve()
        if reports_dir in candidate.parents and candidate.is_file() and candidate.suffix.lower() in {".md", ".pdf"}:
            candidate.unlink()
            flash(f"Deleted report '{safe_name}'.", "info")
        else:
            flash("Report file not found.", "warning")
        return redirect(url_for("reports_view"))

    @app.errorhandler(400)
    def bad_request(_error):
        return render_template(
            "error.html",
            code=400,
            title="Bad Request",
            message="The submitted request could not be validated. Please check your input.",
        ), 400

    @app.errorhandler(403)
    def forbidden(_error):
        return render_template(
            "error.html",
            code=403,
            title="Access Denied",
            message="CSRF validation or authorization check failed for this action.",
        ), 403

    @app.errorhandler(404)
    def not_found(_error):
        return render_template(
            "error.html",
            code=404,
            title="Page Not Found",
            message="The requested assessment view does not exist.",
        ), 404

    @app.errorhandler(500)
    def internal_error(_error):
        app.logger.error("Handled internal server error safely without exposing trace.")
        return render_template(
            "error.html",
            code=500,
            title="Internal Application Error",
            message="An unexpected error occurred while processing the request.",
        ), 500

    return app


app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
