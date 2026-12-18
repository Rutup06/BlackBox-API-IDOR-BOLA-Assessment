"""Response analysis engine for HTTP telemetry, schema comparison, and sensitive field detection."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from database.models import TestResult, TestRun
from modules.request_tester import load_evidence_payload
from modules.security_utils import redact_sensitive_text

DEFAULT_SENSITIVE_FIELD_NAMES = frozenset(
    {
        "email",
        "phone",
        "phonenumber",
        "mobile",
        "address",
        "ssn",
        "dob",
        "dateofbirth",
        "accountbalance",
        "balance",
        "iban",
        "creditcard",
        "password",
        "secret",
        "token",
        "access_token",
        "refresh_token",
        "apikey",
        "api_key",
    }
)

OWNER_KEYS = ("ownerId", "owner_id", "userId", "user_id", "accountId", "account_id")
OBJECT_KEYS = ("id", "objectId", "object_id", "recordId", "record_id", "userId", "user_id")

_EMAIL_VALUE_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_PHONE_VALUE_RE = re.compile(r"(?:\+?\d[\d\-\s]{7,}\d)")


@dataclass
class AnalyzedResponse:
    """Structured analysis of a single HTTP response and its redacted evidence."""

    result_id: int
    test_identity: str
    object_id: str | None
    http_status: int | None
    response_time_ms: float | None
    response_size: int
    content_type: str
    is_json: bool = False
    json_keys: list[str] = field(default_factory=list)
    object_identifiers: dict[str, str] = field(default_factory=dict)
    owner_identifiers: dict[str, str] = field(default_factory=dict)
    sensitive_fields_detected: list[str] = field(default_factory=list)
    masked_sensitive_samples: dict[str, str] = field(default_factory=dict)
    classification: str = "Inconclusive"
    context_note: str = ""


def _mask_pii_sample(value: str) -> str:
    """Mask email, phone, or sensitive string values before displaying or storing."""
    text = redact_sensitive_text(str(value))
    if "@" in text:
        local, domain = text.split("@", 1)
        prefix = local[:2] if len(local) > 2 else local[:1]
        return f"{prefix}***@{domain}"
    if len(text) > 4:
        return f"{text[:2]}***{text[-2:]}"
    return "***"


def analyze_single_result(
    *,
    result: TestResult,
    evidence_payload: dict[str, Any] | None = None,
    custom_sensitive_fields: set[str] | frozenset[str] | None = None,
) -> AnalyzedResponse:
    """Analyze status, latency, size, JSON structure, owner IDs, and sensitive fields."""
    sensitive_names = set(DEFAULT_SENSITIVE_FIELD_NAMES)
    if custom_sensitive_fields:
        sensitive_names.update(f.strip().lower() for f in custom_sensitive_fields if f.strip())

    body_text = ""
    if evidence_payload:
        body_text = str(evidence_payload.get("response_body_redacted") or "")

    analyzed = AnalyzedResponse(
        result_id=result.id,
        test_identity=result.test_identity,
        object_id=result.object_id,
        http_status=result.response_status,
        response_time_ms=result.response_time,
        response_size=result.response_size or 0,
        content_type=result.content_type or "",
        classification=result.result_classification,
    )

    if not body_text.strip():
        analyzed.context_note = "Empty response body."
        return analyzed

    try:
        parsed = json.loads(body_text)
    except json.JSONDecodeError:
        # Check non-JSON text safely for email/phone patterns without treating them as automatic vulns.
        if _EMAIL_VALUE_RE.search(body_text):
            analyzed.sensitive_fields_detected.append("email_pattern")
        if _PHONE_VALUE_RE.search(body_text):
            analyzed.sensitive_fields_detected.append("phone_pattern")
        analyzed.context_note = "Non-JSON response body analyzed."
        return analyzed

    analyzed.is_json = True
    sample = parsed[0] if isinstance(parsed, list) and parsed and isinstance(parsed[0], dict) else parsed
    if not isinstance(sample, dict):
        analyzed.context_note = "JSON response is not an object."
        return analyzed

    analyzed.json_keys = sorted(str(k) for k in sample.keys())
    for key in analyzed.json_keys:
        val = sample.get(key)
        lower_key = key.lower()
        if val is not None and not isinstance(val, (dict, list)):
            val_str = str(val)
            if key in OBJECT_KEYS:
                analyzed.object_identifiers[key] = val_str
            if key in OWNER_KEYS:
                analyzed.owner_identifiers[key] = val_str

            is_sensitive_key = lower_key in sensitive_names
            has_email = bool(_EMAIL_VALUE_RE.fullmatch(val_str.strip()))
            has_phone = bool(_PHONE_VALUE_RE.fullmatch(val_str.strip())) and len(val_str.strip()) >= 8
            if is_sensitive_key or has_email or has_phone:
                analyzed.sensitive_fields_detected.append(key)
                analyzed.masked_sensitive_samples[key] = _mask_pii_sample(val_str)
        elif lower_key in sensitive_names:
            analyzed.sensitive_fields_detected.append(key)

    analyzed.sensitive_fields_detected = sorted(set(analyzed.sensitive_fields_detected))
    if analyzed.sensitive_fields_detected:
        analyzed.context_note = (
            "Sensitive/user-specific fields present ("
            + ", ".join(analyzed.sensitive_fields_detected)
            + "); severity depends on authorization context."
        )
    else:
        analyzed.context_note = "Structured JSON response with no configured sensitive fields."
    return analyzed


def analyze_test_run(
    *,
    test_run: TestRun,
    evidence_dir: Path,
    custom_sensitive_fields: set[str] | frozenset[str] | None = None,
) -> dict[str, Any]:
    """Produce a structured response comparison report across all results in a TestRun."""
    analyzed_items: list[AnalyzedResponse] = []
    for res in test_run.results:
        ev = load_evidence_payload(evidence_dir, res.evidence_reference)
        analyzed_items.append(
            analyze_single_result(
                result=res,
                evidence_payload=ev,
                custom_sensitive_fields=custom_sensitive_fields,
            )
        )

    statuses = sorted({item.http_status for item in analyzed_items if item.http_status is not None})
    sizes = [item.response_size for item in analyzed_items]
    all_sensitive = sorted(
        {field for item in analyzed_items for field in item.sensitive_fields_detected}
    )

    return {
        "test_run_id": test_run.id,
        "endpoint_url": test_run.endpoint.endpoint_url if test_run.endpoint else "",
        "access_policy": test_run.endpoint.access_policy if test_run.endpoint else "owner_only",
        "total_requests": len(analyzed_items),
        "distinct_statuses": statuses,
        "min_size_bytes": min(sizes) if sizes else 0,
        "max_size_bytes": max(sizes) if sizes else 0,
        "sensitive_fields_observed": all_sensitive,
        "items": analyzed_items,
    }
