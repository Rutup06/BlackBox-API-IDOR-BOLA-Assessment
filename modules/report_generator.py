"""Sanitized Markdown and ReportLab PDF security assessment report generator."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape as xml_escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from database.models import Endpoint, Finding, Target, TestResult, TestRun, db
from modules.curl_generator import generate_finding_curl_commands
from modules.endpoint_manager import ValidationError
from modules.security_utils import redact_sensitive_text

_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9_-]+")
SEVERITY_ORDER = ("Critical", "High", "Medium", "Low", "Informational")


def sanitize_report_filename(raw_name: str, ext: str) -> str:
    """Sanitize a report filename to prevent path traversal and invalid characters."""
    cleaned = _SAFE_NAME_RE.sub("_", (raw_name or "api_security_report").strip()).strip("_")
    if not cleaned:
        cleaned = "api_security_report"
    cleaned = cleaned[:80]
    ext_clean = ext.lstrip(".").lower()
    if ext_clean not in {"md", "pdf"}:
        raise ValidationError("Unsupported report format.")
    return f"{cleaned}.{ext_clean}"


def _safe_report_path(reports_dir: Path, filename: str) -> Path:
    reports_dir.mkdir(parents=True, exist_ok=True)
    safe_base = Path(filename).name
    resolved = (reports_dir / safe_base).resolve()
    if reports_dir.resolve() not in resolved.parents:
        raise ValidationError("Invalid report output path.")
    return resolved


def _collect_report_context(
    *,
    target_id: int | None = None,
    report_title: str = "Black-Box API IDOR/BOLA Security Assessment Report",
    assessor_name: str = "Security Assessment Analyst",
) -> dict[str, Any]:
    """Query SQLite records and redact any sensitive tokens before rendering reports."""
    if target_id:
        targets = Target.query.filter_by(id=target_id).all()
        endpoints = Endpoint.query.filter_by(target_id=target_id).all()
        runs = TestRun.query.filter_by(target_id=target_id).order_by(TestRun.started_at.desc()).all()
        ep_ids = [ep.id for ep in endpoints]
        findings = (
            Finding.query.filter(Finding.endpoint_id.in_(ep_ids))
            .order_by(Finding.created_at.desc())
            .all()
            if ep_ids
            else []
        )
    else:
        targets = Target.query.order_by(Target.created_at.desc()).all()
        endpoints = Endpoint.query.order_by(Endpoint.created_at.desc()).all()
        runs = TestRun.query.order_by(TestRun.started_at.desc()).all()
        findings = Finding.query.order_by(Finding.created_at.desc()).all()

    run_ids = [r.id for r in runs]
    total_requests = (
        TestResult.query.filter(TestResult.test_run_id.in_(run_ids)).count() if run_ids else 0
    )
    tested_endpoint_ids = {r.endpoint_id for r in runs if r.status == "completed"}

    severity_counts = {sev: 0 for sev in SEVERITY_ORDER}
    confirmed = []
    potential = []
    inconclusive = []
    enforced = []
    retested = []

    for f in findings:
        if f.severity in severity_counts:
            severity_counts[f.severity] += 1
        if f.vulnerability_type == "Confirmed IDOR/BOLA":
            confirmed.append(f)
        elif f.vulnerability_type in (
            "Potential IDOR/BOLA",
            "Authentication weakness",
            "Sensitive data exposure",
        ):
            potential.append(f)
        elif f.vulnerability_type == "Authorization enforced":
            enforced.append(f)
        else:
            inconclusive.append(f)

        if f.verification_status in ("Retested", "Remediated"):
            retested.append(f)

    target_urls = [t.base_url for t in targets]
    testing_status = "Completed" if any(r.status == "completed" for r in runs) else (
        "In Progress / Aborted" if runs else "Not Yet Tested"
    )

    return {
        "report_title": redact_sensitive_text(report_title.strip() or "API Security Assessment Report"),
        "assessor_name": redact_sensitive_text(assessor_name.strip() or "Security Analyst"),
        "assessment_date": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "target_url_summary": ", ".join(target_urls) if target_urls else "No target configured",
        "testing_status": testing_status,
        "targets": targets,
        "endpoints": endpoints,
        "endpoints_tested_count": len(tested_endpoint_ids),
        "runs": runs,
        "total_requests": total_requests,
        "findings": findings,
        "confirmed_findings": confirmed,
        "potential_findings": potential,
        "enforced_findings": enforced,
        "inconclusive_findings": inconclusive,
        "retested_findings": retested,
        "severity_counts": severity_counts,
    }


def _render_markdown(ctx: dict[str, Any]) -> str:
    """Build a 16-section Markdown vulnerability assessment report."""
    lines: list[str] = []
    lines.append(f"# {ctx['report_title']}")
    lines.append("")
    lines.append("## 1. Cover Page")
    lines.append(f"- **Assessment Title:** {ctx['report_title']}")
    lines.append(f"- **Assessment Date:** {ctx['assessment_date']}")
    lines.append(f"- **Target URL(s):** {ctx['target_url_summary']}")
    lines.append(f"- **Testing Status:** {ctx['testing_status']}")
    lines.append(f"- **Prepared By:** {ctx['assessor_name']}")
    lines.append("- **Classification:** Confidential — Authorized Security Assessment")
    lines.append("")

    lines.append("## 2. Executive Summary")
    lines.append(
        f"This black-box API security assessment evaluated **{len(ctx['endpoints'])}** documented "
        f"endpoint(s) ({ctx['endpoints_tested_count']} tested across **{len(ctx['runs'])}** test run(s) "
        f"and **{ctx['total_requests']}** controlled HTTP requests). "
        f"The assessment identified **{len(ctx['confirmed_findings'])}** Confirmed IDOR/BOLA "
        f"vulnerability(ies), **{len(ctx['potential_findings'])}** Potential / Authentication finding(s) "
        f"requiring review, **{len(ctx['enforced_findings'])}** verified Authorization Enforced check(s), "
        f"and **{len(ctx['inconclusive_findings'])}** Inconclusive test outcome(s)."
    )
    lines.append("")
    lines.append("### Severity Distribution")
    lines.append("| Severity | Count |")
    lines.append("|---|---|")
    for sev in SEVERITY_ORDER:
        lines.append(f"| {sev} | {ctx['severity_counts'][sev]} |")
    lines.append("")

    lines.append("## 3. Assessment Objective")
    lines.append(
        "Identify, verify, and document Insecure Direct Object Reference (IDOR) and Broken Object "
        "Level Authorization (BOLA) weaknesses (OWASP API1:2023) using controlled multi-account "
        "boundary comparisons and safe parameter manipulation."
    )
    lines.append("")

    lines.append("## 4. Scope and Authorization")
    if ctx["targets"]:
        for t in ctx["targets"]:
            notes = redact_sensitive_text(t.authorized_scope_notes or "No additional scope notes.")
            lines.append(
                f"- **{t.name}** (`{t.base_url}`) — Environment: `{t.environment_type}`, "
                f"Authorization Confirmed: `{t.authorization_confirmed}`. Notes: {notes}"
            )
    else:
        lines.append("- No targets configured in database.")
    lines.append("")

    lines.append("## 5. Testing Methodology")
    lines.append(
        "1. **Endpoint Documentation:** Manual inventory and validated JSON/CSV ingestion.\n"
        "2. **Controlled Parameter Testing:** Sequential replacement of up to 10 configured object IDs.\n"
        "3. **Authentication & Boundary Comparison:** Account A vs Account B vs Unauthenticated access checks.\n"
        "4. **Response Analysis:** Evaluation of HTTP status codes, JSON structure, returned owner IDs, and masked sensitive fields.\n"
        "5. **Verification Rule:** Findings are marked *Confirmed IDOR/BOLA* only when evidence establishes cross-account access to another identity's private object."
    )
    lines.append("")

    lines.append("## 6. Target Information")
    lines.append("| Target Name | Base URL | Application URL | Environment | Timeout (s) | Authorized |")
    lines.append("|---|---|---|---|---|---|")
    for t in ctx["targets"]:
        lines.append(
            f"| {t.name} | `{t.base_url}` | `{t.app_url or '-'}` | {t.environment_type} | {t.timeout_seconds} | {t.authorization_confirmed} |"
        )
    if not ctx["targets"]:
        lines.append("| None | - | - | - | - | - |")
    lines.append("")

    lines.append("## 7. Endpoint Inventory")
    lines.append("| Method | Endpoint URL | Parameter | Access Policy | Category |")
    lines.append("|---|---|---|---|---|")
    for ep in ctx["endpoints"]:
        lines.append(
            f"| {ep.http_method} | `{ep.endpoint_url}` | `{ep.parameter_name or '-'}` | {ep.access_policy} | {ep.category} |"
        )
    if not ctx["endpoints"]:
        lines.append("| - | No endpoints documented | - | - | - |")
    lines.append("")

    lines.append("## 8. Testing Summary")
    lines.append(f"- **Endpoints Documented:** {len(ctx['endpoints'])}")
    lines.append(f"- **Endpoints Tested:** {ctx['endpoints_tested_count']}")
    lines.append(f"- **Test Runs Executed:** {len(ctx['runs'])}")
    lines.append(f"- **Total Controlled Requests:** {ctx['total_requests']}")
    lines.append("")

    lines.append("## 9. Vulnerability Findings")
    lines.append(
        "Findings below explicitly separate confirmed BOLA/IDOR vulnerabilities from potential findings, "
        "inconclusive results, and verified authorization controls."
    )
    lines.append("")
    if ctx["findings"]:
        for idx, f in enumerate(ctx["findings"], start=1):
            lines.append(f"### Finding {idx}: {redact_sensitive_text(f.title)}")
            lines.append(f"- **Classification:** {f.vulnerability_type}")
            lines.append(f"- **Severity:** {f.severity}")
            lines.append(f"- **Verification Status:** {f.verification_status}")
            lines.append(f"- **Endpoint:** `{f.http_method or ''} {f.endpoint.endpoint_url if f.endpoint else ''}`")
            lines.append(f"- **Parameter:** `{f.parameter_name or '-'}`")
            lines.append(
                f"- **Identity / Ownership:** Account=`{f.test_account or '-'}`, "
                f"Expected Owner=`{f.expected_owner or '-'}`, Actual Owner=`{f.actual_owner or '-'}`"
            )
            lines.append(f"- **HTTP Status:** {f.http_status_code or '-'}")
            lines.append(f"- **Description:** {redact_sensitive_text(f.description)}")
            lines.append("")
    else:
        lines.append("No findings recorded in database.")
        lines.append("")

    lines.append("## 10. Evidence and Reproduction Steps")
    if ctx["findings"]:
        for idx, f in enumerate(ctx["findings"], start=1):
            curls = generate_finding_curl_commands(f)
            lines.append(f"### Evidence {idx}: {redact_sensitive_text(f.title)}")
            lines.append(f"- **Sanitized Evidence:** {redact_sensitive_text(f.evidence or 'N/A')}")
            lines.append("- **Reproduction Steps:**")
            lines.append(redact_sensitive_text(f.reproduction_steps or "N/A"))
            lines.append("- **Sanitized cURL Command (Authenticated):**")
            lines.append("```bash")
            lines.append(curls["authenticated"])
            lines.append("```")
            lines.append("- **Sanitized cURL Command (Unauthenticated):**")
            lines.append("```bash")
            lines.append(curls["unauthenticated"])
            lines.append("```")
            lines.append("")
    else:
        lines.append("No evidence records available.")
        lines.append("")

    lines.append("## 11. Impact Analysis")
    for f in ctx["confirmed_findings"] + ctx["potential_findings"]:
        lines.append(f"- **{redact_sensitive_text(f.title)} ({f.severity}):** {redact_sensitive_text(f.impact or '')}")
    if not (ctx["confirmed_findings"] or ctx["potential_findings"]):
        lines.append("- No confirmed or potential authorization bypass impacts were observed.")
    lines.append("")

    lines.append("## 12. CVSS 3.1 Assessment")
    scored = [f for f in ctx["findings"] if f.cvss_score is not None or f.cvss_justification]
    if scored:
        for f in scored:
            score_str = f"{f.cvss_score}" if f.cvss_score is not None else "Not Assigned"
            vector_str = f.cvss_vector or "N/A"
            lines.append(
                f"- **{redact_sensitive_text(f.title)}** — Score: `{score_str}` | Vector: `{vector_str}`\n"
                f"  - *Assumptions & Justification:* {redact_sensitive_text(f.cvss_justification or 'None recorded.')}"
            )
    else:
        lines.append("- No CVSS scores assigned.")
    lines.append("")

    lines.append("## 13. Remediation Recommendations")
    if ctx["findings"]:
        for f in ctx["findings"]:
            lines.append(f"### {redact_sensitive_text(f.title)}")
            lines.append(redact_sensitive_text(f.remediation or "Enforce server-side object-level authorization."))
            lines.append("")
    else:
        lines.append(
            "- Maintain server-side object ownership checks (`resource.owner_id == current_user.id`) "
            "on all non-public endpoints and add automated regression tests."
        )
        lines.append("")

    lines.append("## 14. Retesting Results")
    if ctx["retested_findings"]:
        for f in ctx["retested_findings"]:
            lines.append(
                f"- **{redact_sensitive_text(f.title)}** — Status: `{f.verification_status}` ({f.vulnerability_type})"
            )
    else:
        lines.append("- No findings have been marked Retested or Remediated yet.")
    lines.append("")

    lines.append("## 15. Conclusion")
    lines.append(
        f"Based on the controlled assessment conducted on {ctx['assessment_date']}, "
        f"{len(ctx['confirmed_findings'])} confirmed IDOR/BOLA issue(s) and "
        f"{len(ctx['potential_findings'])} potential/authentication issue(s) were documented. "
        "All confirmed and potential authorization issues should be remediated and retested before production deployment."
    )
    lines.append("")

    lines.append("## 16. References")
    lines.append("- OWASP API Security Top 10 (2023) — API1:2023 Broken Object Level Authorization")
    lines.append("- CWE-639: Authorization Bypass Through User-Controlled Key")
    lines.append("- OWASP Application Security Verification Standard (ASVS) v4.0 — V4 Access Control")
    lines.append("- NIST SP 800-115: Technical Guide to Information Security Testing and Assessment")
    lines.append("")

    return redact_sensitive_text("\n".join(lines))


def _render_pdf(ctx: dict[str, Any], output_path: Path) -> None:
    """Render a professional 16-section PDF report using ReportLab."""
    doc = SimpleDocTemplate(
        str(output_path),
        pagesize=letter,
        rightMargin=0.65 * inch,
        leftMargin=0.65 * inch,
        topMargin=0.7 * inch,
        bottomMargin=0.7 * inch,
        title=ctx["report_title"],
    )
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Title"],
        fontSize=20,
        textColor=colors.HexColor("#0f172a"),
        spaceAfter=14,
    )
    h2_style = ParagraphStyle(
        "SectionHeading",
        parent=styles["Heading2"],
        fontSize=13,
        textColor=colors.HexColor("#1d4ed8"),
        spaceBefore=12,
        spaceAfter=6,
    )
    h3_style = ParagraphStyle(
        "SubHeading",
        parent=styles["Heading3"],
        fontSize=10.5,
        textColor=colors.HexColor("#0f172a"),
        spaceBefore=8,
        spaceAfter=4,
    )
    body_style = ParagraphStyle(
        "BodyTextClean",
        parent=styles["BodyText"],
        fontSize=9.5,
        leading=13,
        spaceAfter=6,
    )

    def p(text: str, style=body_style) -> Paragraph:
        safe = xml_escape(redact_sensitive_text(text)).replace("\n", "<br/>")
        return Paragraph(safe, style)

    story = []

    # 1. Cover Page
    story.append(Spacer(1, 0.8 * inch))
    story.append(p(ctx["report_title"], title_style))
    story.append(p("1. Cover Page", h2_style))
    cover_data = [
        ["Assessment Date", ctx["assessment_date"]],
        ["Target URL(s)", ctx["target_url_summary"]],
        ["Testing Status", ctx["testing_status"]],
        ["Prepared By", ctx["assessor_name"]],
        ["Classification", "Confidential - Authorized Security Assessment"],
    ]
    cover_table = Table(
        [[p(k), p(v)] for k, v in cover_data],
        colWidths=[2.0 * inch, 4.9 * inch],
    )
    cover_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#e2e8f0")),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#94a3b8")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("PADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.append(cover_table)
    story.append(PageBreak())

    # 2. Executive Summary
    story.append(p("2. Executive Summary", h2_style))
    story.append(
        p(
            f"This black-box API assessment evaluated {len(ctx['endpoints'])} endpoint(s) "
            f"({ctx['endpoints_tested_count']} tested across {len(ctx['runs'])} test run(s) and "
            f"{ctx['total_requests']} controlled HTTP requests). "
            f"Results: {len(ctx['confirmed_findings'])} Confirmed IDOR/BOLA, "
            f"{len(ctx['potential_findings'])} Potential/Authentication findings, "
            f"{len(ctx['enforced_findings'])} Authorization Enforced, and "
            f"{len(ctx['inconclusive_findings'])} Inconclusive."
        )
    )
    sev_rows = [[p("Severity"), p("Count")]] + [
        [p(sev), p(str(ctx["severity_counts"][sev]))] for sev in SEVERITY_ORDER
    ]
    sev_table = Table(sev_rows, colWidths=[3.0 * inch, 1.5 * inch])
    sev_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#94a3b8")),
                ("PADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.append(sev_table)

    # 3. Assessment Objective
    story.append(p("3. Assessment Objective", h2_style))
    story.append(
        p(
            "Discover, verify, and document Insecure Direct Object Reference (IDOR) and Broken Object "
            "Level Authorization (BOLA) vulnerabilities in authorized APIs while distinguishing confirmed "
            "cross-account access from inconclusive responses."
        )
    )

    # 4. Scope and Authorization
    story.append(p("4. Scope and Authorization", h2_style))
    if ctx["targets"]:
        for t in ctx["targets"]:
            story.append(
                p(
                    f"- {t.name} ({t.base_url}) | Environment: {t.environment_type} | "
                    f"Authorization Confirmed: {t.authorization_confirmed} | "
                    f"Notes: {t.authorized_scope_notes or 'None'}"
                )
            )
    else:
        story.append(p("No targets configured."))

    # 5. Testing Methodology
    story.append(p("5. Testing Methodology", h2_style))
    story.append(
        p(
            "Controlled sequential testing (max 10 IDs/run), Account A vs Account B vs Unauthenticated "
            "comparison, JSON structure & owner ID analysis, and rule-based vulnerability verification."
        )
    )

    # 6. Target Information
    story.append(p("6. Target Information", h2_style))
    t_rows = [[p("Name"), p("Base URL"), p("Env"), p("Timeout"), p("Confirmed")]]
    for t in ctx["targets"]:
        t_rows.append(
            [
                p(t.name),
                p(t.base_url),
                p(t.environment_type),
                p(f"{t.timeout_seconds}s"),
                p(str(t.authorization_confirmed)),
            ]
        )
    if len(t_rows) == 1:
        t_rows.append([p("-"), p("-"), p("-"), p("-"), p("-")])
    t_table = Table(t_rows, colWidths=[1.3 * inch, 2.3 * inch, 1.1 * inch, 0.9 * inch, 1.1 * inch])
    t_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#94a3b8")),
                ("PADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    story.append(t_table)

    # 7. Endpoint Inventory
    story.append(p("7. Endpoint Inventory", h2_style))
    ep_rows = [[p("Method"), p("URL"), p("Param"), p("Policy")]]
    for ep in ctx["endpoints"]:
        ep_rows.append(
            [p(ep.http_method), p(ep.endpoint_url), p(ep.parameter_name or "-"), p(ep.access_policy)]
        )
    if len(ep_rows) == 1:
        ep_rows.append([p("-"), p("No endpoints recorded"), p("-"), p("-")])
    ep_table = Table(ep_rows, colWidths=[0.8 * inch, 3.6 * inch, 1.2 * inch, 1.3 * inch])
    ep_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#94a3b8")),
                ("PADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    story.append(ep_table)

    # 8. Testing Summary
    story.append(p("8. Testing Summary", h2_style))
    story.append(
        p(
            f"Endpoints Documented: {len(ctx['endpoints'])} | Endpoints Tested: {ctx['endpoints_tested_count']} | "
            f"Test Runs: {len(ctx['runs'])} | Requests Executed: {ctx['total_requests']}"
        )
    )

    # 9. Vulnerability Findings
    story.append(p("9. Vulnerability Findings", h2_style))
    if ctx["findings"]:
        for idx, f in enumerate(ctx["findings"], start=1):
            story.append(p(f"{idx}. {f.title} [{f.vulnerability_type} / {f.severity}]", h3_style))
            story.append(
                p(
                    f"Status: {f.verification_status} | Endpoint: {f.http_method or ''} "
                    f"{f.endpoint.endpoint_url if f.endpoint else ''} | Param: {f.parameter_name or '-'}\n"
                    f"Account: {f.test_account or '-'} | Expected Owner: {f.expected_owner or '-'} | "
                    f"Actual Owner: {f.actual_owner or '-'} | HTTP Status: {f.http_status_code or '-'}\n"
                    f"{f.description}"
                )
            )
    else:
        story.append(p("No findings recorded."))

    # 10. Evidence and Reproduction Steps
    story.append(p("10. Evidence and Reproduction Steps", h2_style))
    for f in ctx["findings"]:
        curls = generate_finding_curl_commands(f)
        story.append(p(f.title, h3_style))
        story.append(
            p(
                f"Evidence: {f.evidence or 'N/A'}\n"
                f"Reproduction:\n{f.reproduction_steps or 'N/A'}\n"
                f"Sanitized cURL (Authenticated): {curls['authenticated']}\n"
                f"Sanitized cURL (Unauthenticated): {curls['unauthenticated']}"
            )
        )
    if not ctx["findings"]:
        story.append(p("No evidence items recorded."))

    # 11. Impact Analysis
    story.append(p("11. Impact Analysis", h2_style))
    for f in ctx["confirmed_findings"] + ctx["potential_findings"]:
        story.append(p(f"- {f.title} ({f.severity}): {f.impact or ''}"))
    if not (ctx["confirmed_findings"] or ctx["potential_findings"]):
        story.append(p("No confirmed or potential authorization bypass impacts recorded."))

    # 12. CVSS 3.1 Assessment
    story.append(p("12. CVSS 3.1 Assessment", h2_style))
    for f in ctx["findings"]:
        if f.cvss_score is not None or f.cvss_justification:
            story.append(
                p(
                    f"- {f.title}: Score={f.cvss_score if f.cvss_score is not None else 'N/A'} | "
                    f"Vector={f.cvss_vector or 'N/A'}\n"
                    f"  Justification: {f.cvss_justification or 'None'}"
                )
            )
    if not ctx["findings"]:
        story.append(p("No CVSS assessments recorded."))

    # 13. Remediation Recommendations
    story.append(p("13. Remediation Recommendations", h2_style))
    for f in ctx["findings"]:
        story.append(p(f"{f.title}:\n{f.remediation or ''}"))
    if not ctx["findings"]:
        story.append(p("Enforce server-side object ownership checks across all non-public endpoints."))

    # 14. Retesting Results
    story.append(p("14. Retesting Results", h2_style))
    if ctx["retested_findings"]:
        for f in ctx["retested_findings"]:
            story.append(p(f"- {f.title}: {f.verification_status} ({f.vulnerability_type})"))
    else:
        story.append(p("No findings marked Retested or Remediated yet."))

    # 15. Conclusion
    story.append(p("15. Conclusion", h2_style))
    story.append(
        p(
            f"Assessment concluded with {len(ctx['confirmed_findings'])} confirmed IDOR/BOLA issue(s) "
            f"and {len(ctx['potential_findings'])} potential/authentication issue(s). "
            "Remediate confirmed issues and re-run automated boundary tests."
        )
    )

    # 16. References
    story.append(p("16. References", h2_style))
    story.append(
        p(
            "- OWASP API Security Top 10 (2023): API1:2023 Broken Object Level Authorization\n"
            "- CWE-639: Authorization Bypass Through User-Controlled Key\n"
            "- OWASP ASVS v4.0 Access Control Requirements\n"
            "- NIST SP 800-115"
        )
    )

    doc.build(story)


def generate_assessment_reports(
    *,
    reports_dir: Path,
    report_format: str = "both",
    filename_prefix: str = "api_assessment_report",
    target_id: int | None = None,
    report_title: str = "Black-Box API IDOR/BOLA Security Assessment Report",
    assessor_name: str = "Security Assessment Analyst",
) -> list[Path]:
    """Generate sanitized Markdown and/or PDF reports in reports_dir."""
    fmt = (report_format or "both").strip().lower()
    if fmt not in {"markdown", "md", "pdf", "both"}:
        raise ValidationError("Report format must be 'markdown', 'pdf', or 'both'.")

    ctx = _collect_report_context(
        target_id=target_id,
        report_title=report_title,
        assessor_name=assessor_name,
    )
    timestamp_tag = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    stem = f"{filename_prefix}_{timestamp_tag}"

    generated_paths: list[Path] = []
    if fmt in {"markdown", "md", "both"}:
        md_name = sanitize_report_filename(stem, "md")
        md_path = _safe_report_path(reports_dir, md_name)
        md_path.write_text(_render_markdown(ctx), encoding="utf-8")
        generated_paths.append(md_path)

    if fmt in {"pdf", "both"}:
        pdf_name = sanitize_report_filename(stem, "pdf")
        pdf_path = _safe_report_path(reports_dir, pdf_name)
        _render_pdf(ctx, pdf_path)
        generated_paths.append(pdf_path)

    return generated_paths


def _build_disclosure_record(finding: Finding, assessor_name: str) -> dict[str, Any]:
    """Assemble sanitized fields for a Responsible Vulnerability Disclosure Report."""
    endpoint = finding.endpoint
    target = endpoint.target if endpoint else None
    curls = generate_finding_curl_commands(finding)
    expected_resp = (
        "HTTP 403 Forbidden (or HTTP 404 Not Found) when an authenticated account requests "
        "an object owned by another identity, and HTTP 401 Unauthorized when unauthenticated."
    )
    actual_resp = (
        f"HTTP {finding.http_status_code or '2xx'} returned for {finding.test_account or 'test identity'} "
        f"(expected owner: {finding.expected_owner or 'N/A'}, actual owner returned: {finding.actual_owner or 'N/A'})."
    )
    preconditions = (
        f"1. Valid synthetic test session for {finding.test_account or 'an authenticated user'} on an authorized target.\n"
        f"2. Endpoint '{endpoint.endpoint_url if endpoint else ''}' enforces '{endpoint.access_policy if endpoint else 'owner_only'}' policy.\n"
        f"3. Known target object identifier via parameter '{finding.parameter_name or 'objectId'}'."
    )
    scope_text = (
        f"Target: {target.name if target else 'Authorized Lab'} ({target.base_url if target else '-'})\n"
        f"Environment: {target.environment_type if target else 'localhost'}\n"
        f"Authorization Confirmed: {target.authorization_confirmed if target else False}\n"
        f"Scope Notes: {redact_sensitive_text((target.authorized_scope_notes if target else None) or 'Authorized local/lab testing scope.')}"
    )
    retesting = (
        f"Current Verification Status: {finding.verification_status}\n"
        + (
            "Retesting confirmed remediation or authorization enforcement."
            if finding.verification_status in ("Retested", "Remediated")
            else "Pending remediation and regression verification using Account A vs. Account B boundary tests."
        )
    )
    disclosure_statement = (
        "This Responsible Vulnerability Disclosure Report was prepared solely for authorized security "
        "assessment and remediation purposes. Testing was conducted exclusively against an authorized "
        "local/private-lab environment using synthetic accounts and bounded request rates. All secrets, "
        "bearer tokens, session cookies, and sensitive personal identifiers have been redacted. No data "
        "was exfiltrated or altered beyond minimal proof-of-concept verification."
    )

    return {
        "title": redact_sensitive_text(finding.title),
        "vuln_type": "IDOR/BOLA" if "IDOR" in finding.vulnerability_type else finding.vulnerability_type,
        "classification": finding.vulnerability_type,
        "affected_endpoint": f"{finding.http_method or (endpoint.http_method if endpoint else 'GET')} {endpoint.endpoint_url if endpoint else '-'}",
        "description": redact_sensitive_text(finding.description),
        "preconditions": redact_sensitive_text(preconditions),
        "scope": scope_text,
        "steps_to_reproduce": redact_sensitive_text(finding.reproduction_steps or "N/A"),
        "curl_authenticated": curls["authenticated"],
        "curl_unauthenticated": curls["unauthenticated"],
        "expected_vs_actual": redact_sensitive_text(
            f"Expected Response: {expected_resp}\nActual Response: {actual_resp}"
        ),
        "proof_of_concept": redact_sensitive_text(finding.evidence or "No sanitized PoC evidence recorded."),
        "security_impact": redact_sensitive_text(finding.impact or "Unauthorized cross-account data access."),
        "cvss_score": finding.cvss_score,
        "cvss_vector": finding.cvss_vector or "Not Assigned",
        "severity": finding.severity,
        "cvss_justification": redact_sensitive_text(finding.cvss_justification or "No CVSS justification recorded."),
        "remediation": redact_sensitive_text(finding.remediation or "Enforce server-side object ownership validation."),
        "retesting": retesting,
        "disclosure_statement": disclosure_statement,
        "assessor_name": redact_sensitive_text(assessor_name.strip() or "Security Researcher"),
        "report_date": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
    }


def _render_disclosure_markdown(records: list[dict[str, Any]]) -> str:
    lines: list[str] = [
        "# Responsible Vulnerability Disclosure Report",
        "",
        f"- **Generated:** {records[0]['report_date']}",
        f"- **Prepared By:** {records[0]['assessor_name']}",
        f"- **Findings Included:** {len(records)}",
        "",
    ]

    for idx, rec in enumerate(records, start=1):
        lines.extend(
            [
                f"---",
                f"## Advisory {idx}: {rec['title']}",
                "",
                "### 1. Vulnerability Title",
                rec["title"],
                "",
                "### 2. Vulnerability Type",
                f"{rec['vuln_type']} ({rec['classification']})",
                "",
                "### 3. Affected Endpoint",
                f"`{rec['affected_endpoint']}`",
                "",
                "### 4. Vulnerability Description",
                rec["description"],
                "",
                "### 5. Preconditions",
                rec["preconditions"],
                "",
                "### 6. Scope and Authorization",
                rec["scope"],
                "",
                "### 7. Steps to Reproduce",
                rec["steps_to_reproduce"],
                "",
                "### 8. Sanitized cURL Commands",
                "**Authenticated Testing Example:**",
                "```bash",
                rec["curl_authenticated"],
                "```",
                "**Unauthenticated Testing Example:**",
                "```bash",
                rec["curl_unauthenticated"],
                "```",
                "",
                "### 9. Expected versus Actual Response",
                rec["expected_vs_actual"],
                "",
                "### 10. Proof of Concept",
                rec["proof_of_concept"],
                "",
                "### 11. Security Impact",
                rec["security_impact"],
                "",
                "### 12. CVSS 3.1 Vector and Score",
                f"- **Base Score:** {rec['cvss_score'] if rec['cvss_score'] is not None else 'Not Assigned'} ({rec['severity']})",
                f"- **Vector String:** `{rec['cvss_vector']}`",
                f"- **Metric Justification:** {rec['cvss_justification']}",
                "",
                "### 13. Remediation Recommendations",
                rec["remediation"],
                "",
                "### 14. Retesting Results",
                rec["retesting"],
                "",
                "### 15. Responsible Disclosure Statement",
                rec["disclosure_statement"],
                "",
            ]
        )

    return redact_sensitive_text("\n".join(lines))


def _render_disclosure_pdf(records: list[dict[str, Any]], output_path: Path) -> None:
    doc = SimpleDocTemplate(
        str(output_path),
        pagesize=letter,
        rightMargin=0.65 * inch,
        leftMargin=0.65 * inch,
        topMargin=0.7 * inch,
        bottomMargin=0.7 * inch,
        title="Responsible Vulnerability Disclosure Report",
    )
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "DisclosureTitle",
        parent=styles["Title"],
        fontSize=19,
        textColor=colors.HexColor("#0f172a"),
        spaceAfter=10,
    )
    h2_style = ParagraphStyle(
        "DisclosureH2",
        parent=styles["Heading2"],
        fontSize=12.5,
        textColor=colors.HexColor("#1d4ed8"),
        spaceBefore=10,
        spaceAfter=5,
    )
    h3_style = ParagraphStyle(
        "DisclosureH3",
        parent=styles["Heading3"],
        fontSize=10.5,
        textColor=colors.HexColor("#0f172a"),
        spaceBefore=7,
        spaceAfter=3,
    )
    body_style = ParagraphStyle(
        "DisclosureBody",
        parent=styles["BodyText"],
        fontSize=9.3,
        leading=13,
        spaceAfter=5,
    )

    def p(text: str, style=body_style) -> Paragraph:
        safe = xml_escape(redact_sensitive_text(text)).replace("\n", "<br/>")
        return Paragraph(safe, style)

    story = [
        p("Responsible Vulnerability Disclosure Report", title_style),
        p(f"Generated: {records[0]['report_date']} | Prepared By: {records[0]['assessor_name']}"),
        Spacer(1, 0.15 * inch),
    ]

    for idx, rec in enumerate(records, start=1):
        if idx > 1:
            story.append(PageBreak())
        story.append(p(f"Advisory {idx}: {rec['title']}", h2_style))
        sections = [
            ("1. Vulnerability Title", rec["title"]),
            ("2. Vulnerability Type", f"{rec['vuln_type']} ({rec['classification']})"),
            ("3. Affected Endpoint", rec["affected_endpoint"]),
            ("4. Vulnerability Description", rec["description"]),
            ("5. Preconditions", rec["preconditions"]),
            ("6. Scope and Authorization", rec["scope"]),
            ("7. Steps to Reproduce", rec["steps_to_reproduce"]),
            (
                "8. Sanitized cURL Commands",
                f"Authenticated:\n{rec['curl_authenticated']}\n\nUnauthenticated:\n{rec['curl_unauthenticated']}",
            ),
            ("9. Expected versus Actual Response", rec["expected_vs_actual"]),
            ("10. Proof of Concept", rec["proof_of_concept"]),
            ("11. Security Impact", rec["security_impact"]),
            (
                "12. CVSS 3.1 Vector and Score",
                f"Score: {rec['cvss_score'] if rec['cvss_score'] is not None else 'Not Assigned'} ({rec['severity']})\n"
                f"Vector: {rec['cvss_vector']}\nJustification: {rec['cvss_justification']}",
            ),
            ("13. Remediation Recommendations", rec["remediation"]),
            ("14. Retesting Results", rec["retesting"]),
            ("15. Responsible Disclosure Statement", rec["disclosure_statement"]),
        ]
        for heading, content in sections:
            story.append(p(heading, h3_style))
            story.append(p(content))

    doc.build(story)


def generate_disclosure_reports(
    *,
    reports_dir: Path,
    finding_id: int | None = None,
    report_format: str = "both",
    filename_prefix: str = "responsible_disclosure_report",
    assessor_name: str = "Security Research Intern",
) -> list[Path]:
    """Generate a dedicated Responsible Vulnerability Disclosure Report in Markdown and/or PDF."""
    fmt = (report_format or "both").strip().lower()
    if fmt not in {"markdown", "md", "pdf", "both"}:
        raise ValidationError("Report format must be 'markdown', 'pdf', or 'both'.")

    if finding_id is not None:
        finding = db.session.get(Finding, finding_id)
        if finding is None:
            raise ValidationError("Selected finding does not exist.")
        findings = [finding]
    else:
        findings = (
            Finding.query.filter(
                Finding.vulnerability_type.in_(
                    [
                        "Confirmed IDOR/BOLA",
                        "Potential IDOR/BOLA",
                        "Authentication weakness",
                        "Sensitive data exposure",
                    ]
                )
            )
            .order_by(Finding.created_at.desc())
            .all()
        )
        if not findings:
            findings = Finding.query.order_by(Finding.created_at.desc()).all()

    if not findings:
        raise ValidationError("No findings available to include in a Responsible Disclosure Report.")

    records = [_build_disclosure_record(f, assessor_name) for f in findings]
    timestamp_tag = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    stem = f"{filename_prefix}_{timestamp_tag}"

    generated_paths: list[Path] = []
    if fmt in {"markdown", "md", "both"}:
        md_name = sanitize_report_filename(stem, "md")
        md_path = _safe_report_path(reports_dir, md_name)
        md_path.write_text(_render_disclosure_markdown(records), encoding="utf-8")
        generated_paths.append(md_path)

    if fmt in {"pdf", "both"}:
        pdf_name = sanitize_report_filename(stem, "pdf")
        pdf_path = _safe_report_path(reports_dir, pdf_name)
        _render_disclosure_pdf(records, pdf_path)
        generated_paths.append(pdf_path)

    return generated_paths


def list_generated_reports(reports_dir: Path) -> list[dict[str, Any]]:
    """List generated .md and .pdf report files safely inside reports_dir."""
    if not reports_dir.exists():
        return []
    items = []
    for path in sorted(reports_dir.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True):
        if not path.is_file() or path.suffix.lower() not in {".md", ".pdf"}:
            continue
        stat = path.stat()
        items.append(
            {
                "filename": path.name,
                "format": "PDF" if path.suffix.lower() == ".pdf" else "Markdown",
                "size_kb": round(stat.st_size / 1024, 2),
                "modified_utc": datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).strftime(
                    "%Y-%m-%d %H:%M UTC"
                ),
            }
        )
    return items
