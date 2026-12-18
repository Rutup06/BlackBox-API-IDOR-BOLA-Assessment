"""Official FIRST.org CVSS v3.1 Base Score calculator with metric explanations and justifications."""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any

from modules.endpoint_manager import ValidationError

CVSS_METRIC_DEFINITIONS: dict[str, dict[str, Any]] = {
    "AV": {
        "name": "Attack Vector",
        "options": {
            "N": ("Network", 0.85, "Exploitable remotely over the network (e.g., HTTP API endpoint)."),
            "A": ("Adjacent", 0.62, "Requires access to the same physical or logical local network segment."),
            "L": ("Local", 0.55, "Requires local shell, console, or user-level local access."),
            "P": ("Physical", 0.20, "Requires physical access to the target hardware or device."),
        },
    },
    "AC": {
        "name": "Attack Complexity",
        "options": {
            "L": ("Low", 0.77, "No specialized conditions or race conditions required; repeatable directly."),
            "H": ("High", 0.44, "Depends on conditions outside the attacker's control or timing windows."),
        },
    },
    "PR": {
        "name": "Privileges Required",
        "options": {
            "N": ("None", 0.85, "Attacker needs no prior authentication or account credentials."),
            "L": ("Low", 0.62, "Attacker requires basic standard-user authentication (changed scope: 0.68)."),
            "H": ("High", 0.27, "Attacker requires elevated/administrative privileges (changed scope: 0.50)."),
        },
        "changed_scope_weights": {"N": 0.85, "L": 0.68, "H": 0.50},
    },
    "UI": {
        "name": "User Interaction",
        "options": {
            "N": ("None", 0.85, "Exploitable directly via API call without another user's action."),
            "R": ("Required", 0.62, "Requires a victim user to perform an action (e.g., click a link)."),
        },
    },
    "S": {
        "name": "Scope",
        "options": {
            "U": ("Unchanged", None, "Impact is confined to the vulnerable API/component's security authority."),
            "C": ("Changed", None, "Impacts resources managed by a different security authority/component."),
        },
    },
    "C": {
        "name": "Confidentiality",
        "options": {
            "N": ("None", 0.0, "No confidential data is disclosed."),
            "L": ("Low", 0.22, "Restricted or partial non-critical data disclosure."),
            "H": ("High", 0.56, "Direct disclosure of private user records, PII, or protected objects."),
        },
    },
    "I": {
        "name": "Integrity",
        "options": {
            "N": ("None", 0.0, "No data modification or tampering is possible."),
            "L": ("Low", 0.22, "Limited modification of non-critical object attributes."),
            "H": ("High", 0.56, "Unauthorized modification or deletion of protected user/system objects."),
        },
    },
    "A": {
        "name": "Availability",
        "options": {
            "N": ("None", 0.0, "No disruption to service or resource availability."),
            "L": ("Low", 0.22, "Degraded performance or intermittent resource disruption."),
            "H": ("High", 0.56, "Complete denial of service or permanent resource loss."),
        },
    },
}

METRIC_ORDER = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")


def _cvss_roundup(value: float) -> float:
    """Official CVSS 3.1 Roundup function: round up to nearest 0.1 using integer scaling."""
    int_input = round(value * 100000)
    if (int_input % 10000) == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def map_score_to_severity(score: float) -> str:
    """Map CVSS 3.1 Base Score (0.0 - 10.0) to qualitative severity rating."""
    if score == 0.0:
        return "None"
    if score <= 3.9:
        return "Low"
    if score <= 6.9:
        return "Medium"
    if score <= 8.9:
        return "High"
    return "Critical"


@dataclass
class CvssMetricDetail:
    """Selected metric code, label, explanation, and tester justification."""

    code: str
    name: str
    value: str
    label: str
    explanation: str
    justification: str


@dataclass
class CvssCalculationResult:
    """Complete CVSS 3.1 calculation result with explanations and justifications."""

    base_score: float
    severity: str
    finding_severity: str
    vector_string: str
    impact_subscore: float
    exploitability_subscore: float
    metrics: list[CvssMetricDetail]
    justification_summary: str


def calculate_cvss_31(
    *,
    av: str,
    ac: str,
    pr: str,
    ui: str,
    s: str,
    c: str,
    i: str,
    a: str,
    justifications: dict[str, str] | None = None,
    require_justifications: bool = False,
) -> CvssCalculationResult:
    """Calculate official CVSS 3.1 Base Score, severity, vector, and metric justifications."""
    selections = {
        "AV": (av or "").strip().upper(),
        "AC": (ac or "").strip().upper(),
        "PR": (pr or "").strip().upper(),
        "UI": (ui or "").strip().upper(),
        "S": (s or "").strip().upper(),
        "C": (c or "").strip().upper(),
        "I": (i or "").strip().upper(),
        "A": (a or "").strip().upper(),
    }

    for code in METRIC_ORDER:
        val = selections[code]
        if val not in CVSS_METRIC_DEFINITIONS[code]["options"]:
            raise ValidationError(
                f"Invalid value '{val}' for CVSS 3.1 metric {CVSS_METRIC_DEFINITIONS[code]['name']} ({code})."
            )

    scope = selections["S"]
    weights: dict[str, float] = {}
    metric_details: list[CvssMetricDetail] = []
    just_map = justifications or {}

    for code in METRIC_ORDER:
        defn = CVSS_METRIC_DEFINITIONS[code]
        val = selections[code]
        label, weight, default_explanation = defn["options"][val]
        if code == "PR" and scope == "C":
            weight = defn["changed_scope_weights"][val]
        if weight is not None:
            weights[code] = float(weight)

        user_just = (just_map.get(code) or "").strip()
        if require_justifications and not user_just:
            raise ValidationError(
                f"Justification is required for {defn['name']} ({code}:{val})."
            )
        final_just = user_just or default_explanation
        metric_details.append(
            CvssMetricDetail(
                code=code,
                name=defn["name"],
                value=val,
                label=label,
                explanation=default_explanation,
                justification=final_just,
            )
        )

    iss = 1.0 - ((1.0 - weights["C"]) * (1.0 - weights["I"]) * (1.0 - weights["A"]))
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)

    exploitability = 8.22 * weights["AV"] * weights["AC"] * weights["PR"] * weights["UI"]

    if impact <= 0:
        base_score = 0.0
    elif scope == "U":
        base_score = _cvss_roundup(min(impact + exploitability, 10.0))
    else:
        base_score = _cvss_roundup(min(1.08 * (impact + exploitability), 10.0))

    severity = map_score_to_severity(base_score)
    finding_severity = "Informational" if severity == "None" else severity
    vector_string = (
        f"CVSS:3.1/AV:{selections['AV']}/AC:{selections['AC']}/PR:{selections['PR']}/"
        f"UI:{selections['UI']}/S:{selections['S']}/C:{selections['C']}/I:{selections['I']}/A:{selections['A']}"
    )

    justification_lines = [
        f"{m.name} ({m.code}:{m.value} - {m.label}): {m.justification}"
        for m in metric_details
    ]
    justification_summary = " | ".join(justification_lines)

    return CvssCalculationResult(
        base_score=base_score,
        severity=severity,
        finding_severity=finding_severity,
        vector_string=vector_string,
        impact_subscore=round(max(0.0, impact), 2),
        exploitability_subscore=round(exploitability, 2),
        metrics=metric_details,
        justification_summary=justification_summary,
    )


def parse_cvss_vector(vector_string: str | None) -> dict[str, str]:
    """Parse a CVSS:3.1 vector string into its 8 metric codes (defaults to safe baseline if absent)."""
    defaults = {
        "AV": "N",
        "AC": "L",
        "PR": "L",
        "UI": "N",
        "S": "U",
        "C": "N",
        "I": "N",
        "A": "N",
    }
    if not vector_string or not vector_string.startswith("CVSS:3.1/"):
        return defaults
    parsed = dict(defaults)
    for token in vector_string.split("/")[1:]:
        if ":" not in token:
            continue
        k, v = token.split(":", 1)
        k_up = k.strip().upper()
        v_up = v.strip().upper()
        if k_up in CVSS_METRIC_DEFINITIONS and v_up in CVSS_METRIC_DEFINITIONS[k_up]["options"]:
            parsed[k_up] = v_up
    return parsed
