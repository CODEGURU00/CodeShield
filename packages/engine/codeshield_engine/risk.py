"""Deterministic contextual risk scoring.

``R = 0.35·S + 0.25·E + 0.20·X + 0.20·C`` where every factor is 0–100:

* **S — Severity**: CVSS base score × 10, or the advisory's own severity label
  when no CVSS vector is published.
* **E — Exploit likelihood**: FIRST EPSS probability × 100.
* **X — Exposure**: whether the package is a direct or transitive dependency and
  whether it is production or development scope.
* **C — Criticality**: blast radius from reverse-dependency counts in lockfile
  graphs, with a bonus for direct production dependencies.

Missing evidence never defaults to "safe": the factor takes the neutral value
50, is marked ``unknown`` and is listed in ``flags``. All arithmetic uses
``Decimal`` so the stored score is reproducible. Contextual priority is stored
separately from the advisory's CVSS severity.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from decimal import ROUND_HALF_UP, Decimal
from typing import Any, Mapping

MODEL_VERSION = "codeshield-risk-v1"
FORMULA = "R = 0.35*S + 0.25*E + 0.20*X + 0.20*C"
WEIGHTS: dict[str, Decimal] = {
    "S": Decimal("0.35"),
    "E": Decimal("0.25"),
    "X": Decimal("0.20"),
    "C": Decimal("0.20"),
}
UNKNOWN_FACTOR_VALUE = Decimal("50")
SEVERITY_BANDS: tuple[tuple[Decimal, Decimal, str], ...] = (
    (Decimal("80"), Decimal("100"), "critical"),
    (Decimal("60"), Decimal("79.9"), "high"),
    (Decimal("35"), Decimal("59.9"), "medium"),
    (Decimal("0"), Decimal("34.9"), "low"),
)
SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
ADVISORY_LABEL_SCORES: dict[str, Decimal] = {
    "CRITICAL": Decimal("90"),
    "HIGH": Decimal("70"),
    "MEDIUM": Decimal("45"),
    "LOW": Decimal("20"),
}


def _dec(value: float | int | str | Decimal) -> Decimal:
    return value if isinstance(value, Decimal) else Decimal(str(value))


def _clamp(value: Decimal, low: Decimal = Decimal("0"), high: Decimal = Decimal("100")) -> Decimal:
    return max(low, min(high, value))


def _trim_decimal(value: Decimal) -> str:
    """Render a Decimal with up to three decimals and no trailing zeros."""
    text = f"{value:.3f}".rstrip("0").rstrip(".")
    return text or "0"


def classify_score(score: float | str | Decimal) -> str:
    """Map a 0–100 risk score onto the CodeShield priority bands."""
    value = _dec(score)
    if value >= Decimal("80"):
        return "critical"
    if value >= Decimal("60"):
        return "high"
    if value >= Decimal("35"):
        return "medium"
    return "low"


@dataclass(frozen=True)
class RiskInputs:
    cvss_base_score: float | None = None
    cvss_vector: str | None = None
    advisory_severity_label: str | None = None  # CRITICAL | HIGH | MEDIUM | LOW
    epss_probability: float | None = None
    epss_cve: str | None = None
    epss_status: str = "not_attempted"  # available | unavailable | no_cve | not_attempted
    direct: bool | None = None
    scope: str | None = None  # production | development | None
    dependents_count: int | None = None


@dataclass(frozen=True)
class RiskAssessment:
    score: float
    severity: str
    factors: dict[str, dict[str, Any]]
    flags: tuple[str, ...] = field(default_factory=tuple)
    unknowns: tuple[str, ...] = field(default_factory=tuple)
    explanation: tuple[str, ...] = field(default_factory=tuple)
    model_version: str = MODEL_VERSION

    def to_factors_dict(self) -> dict[str, Any]:
        """JSON-serializable payload persisted in ``findings.risk_factors``."""
        return {
            "model_version": self.model_version,
            "formula": FORMULA,
            "weights": {key: float(value) for key, value in WEIGHTS.items()},
            "score": self.score,
            "severity": self.severity,
            "factors": self.factors,
            "flags": list(self.flags),
            "unknowns": list(self.unknowns),
            "explanation": list(self.explanation),
        }


def _severity_factor(inputs: RiskInputs) -> tuple[Decimal, dict[str, Any], list[str], list[str], str]:
    flags: list[str] = []
    unknowns: list[str] = []
    payload_inputs: dict[str, Any] = {
        "cvss_base_score": inputs.cvss_base_score,
        "cvss_vector": inputs.cvss_vector,
        "advisory_severity_label": inputs.advisory_severity_label,
    }
    if inputs.cvss_base_score is not None:
        base = _clamp(_dec(inputs.cvss_base_score), Decimal("0"), Decimal("10"))
        value = (base * Decimal("10")).quantize(Decimal("0.1"), rounding=ROUND_HALF_UP)
        sentence = (
            f"S = {value}: CVSS base score {base} × 10"
            + (f" from vector {inputs.cvss_vector}." if inputs.cvss_vector else ".")
        )
        return value, {"value": float(value), "source": "cvss", "unknown": False, "inputs": payload_inputs}, flags, unknowns, sentence

    label = (inputs.advisory_severity_label or "").strip().upper()
    if label in ADVISORY_LABEL_SCORES:
        value = ADVISORY_LABEL_SCORES[label]
        sentence = (
            f"S = {value}: no CVSS vector was published, so the advisory severity label {label} was mapped to a fixed score."
        )
        return (
            value,
            {"value": float(value), "source": "advisory_label", "unknown": False, "inputs": payload_inputs},
            flags,
            unknowns,
            sentence,
        )

    value = UNKNOWN_FACTOR_VALUE
    flags.append("severity_unknown")
    unknowns.append("S: neither CVSS score nor advisory severity label was available")
    sentence = "S = 50 (unknown): no CVSS score or advisory severity label was published; neutral value applied, not treated as safe."
    return (
        value,
        {"value": float(value), "source": "unknown", "unknown": True, "inputs": payload_inputs},
        flags,
        unknowns,
        sentence,
    )


def _exploit_factor(inputs: RiskInputs) -> tuple[Decimal, dict[str, Any], list[str], list[str], str]:
    flags: list[str] = []
    unknowns: list[str] = []
    if inputs.epss_probability is not None:
        probability = min(max(_dec(inputs.epss_probability), Decimal("0")), Decimal("1"))
        value = (probability * Decimal("100")).quantize(Decimal("0.1"), rounding=ROUND_HALF_UP)
        sentence = (
            f"E = {value}: FIRST EPSS probability {probability} for {inputs.epss_cve or 'the mapped CVE'} × 100."
        )
        return (
            value,
            {
                "value": float(value),
                "source": "epss",
                "unknown": False,
                "inputs": {"epss": float(probability), "cve": inputs.epss_cve},
            },
            flags,
            unknowns,
            sentence,
        )

    value = UNKNOWN_FACTOR_VALUE
    if inputs.epss_status == "no_cve":
        flags.append("epss_no_cve")
        unknowns.append("E: advisory has no CVE alias, so no EPSS score exists")
        reason = "the advisory has no CVE alias so EPSS does not cover it"
    elif inputs.epss_status == "unavailable":
        flags.append("epss_unavailable")
        unknowns.append("E: FIRST EPSS lookup was unavailable or failed")
        reason = "the EPSS score could not be retrieved"
    else:
        flags.append("epss_unknown")
        unknowns.append("E: EPSS score was not available")
        reason = "no EPSS score was available"
    sentence = f"E = 50 (unknown): {reason}; neutral value applied, not treated as safe."
    return (
        value,
        {
            "value": float(value),
            "source": "unknown",
            "unknown": True,
            "inputs": {"cve": inputs.epss_cve, "epss_status": inputs.epss_status},
        },
        flags,
        unknowns,
        sentence,
    )


def _exposure_factor(inputs: RiskInputs) -> tuple[Decimal, dict[str, Any], list[str], list[str], str]:
    flags: list[str] = []
    unknowns: list[str] = []
    scope = (inputs.scope or "").lower() or None
    payload_inputs = {"direct": inputs.direct, "scope": scope}

    if inputs.direct is True:
        if scope == "production":
            value, reason = Decimal("100"), "direct production dependency"
        elif scope == "development":
            value, reason = Decimal("45"), "direct development dependency"
        else:
            value, reason = Decimal("85"), "direct dependency with unknown scope (manifest declares no scope metadata)"
            flags.append("scope_unknown")
            unknowns.append("X: production vs development scope could not be determined for this direct dependency")
        return (
            value,
            {"value": float(value), "source": "manifest", "unknown": False, "inputs": payload_inputs},
            flags,
            unknowns,
            f"X = {value}: {reason}.",
        )
    if inputs.direct is False:
        if scope == "production":
            value, reason = Decimal("70"), "transitive production dependency"
        elif scope == "development":
            value, reason = Decimal("25"), "transitive development dependency"
        else:
            value, reason = Decimal("55"), "transitive dependency with unknown scope (no scope data in lockfile)"
            flags.append("scope_unknown")
            unknowns.append("X: production vs development scope could not be determined for this transitive dependency")
        return (
            value,
            {"value": float(value), "source": "lockfile", "unknown": False, "inputs": payload_inputs},
            flags,
            unknowns,
            f"X = {value}: {reason}.",
        )

    value = UNKNOWN_FACTOR_VALUE
    flags.append("exposure_context_unavailable")
    unknowns.append("X: no supported project manifest was available to classify dependency exposure")
    return (
        value,
        {"value": float(value), "source": "unknown", "unknown": True, "inputs": payload_inputs},
        flags,
        unknowns,
        "X = 50 (unknown): no supported manifest was found to determine whether this package is direct or transitive; neutral value applied.",
    )


def _criticality_factor(inputs: RiskInputs) -> tuple[Decimal, dict[str, Any], list[str], list[str], str]:
    flags: list[str] = []
    unknowns: list[str] = []
    scope = (inputs.scope or "").lower() or None
    dependents = inputs.dependents_count

    if dependents is None:
        base = UNKNOWN_FACTOR_VALUE
        flags.append("criticality_graph_unavailable")
        unknowns.append("C: no supported lockfile dependency graph was available for reverse-dependency counts")
        base_reason = "reverse-dependency data unavailable (neutral base 50)"
    else:
        capped = max(0, min(int(dependents), 5))
        base = _clamp(Decimal("25") + Decimal("15") * Decimal(capped))
        base_reason = f"{max(0, int(dependents))} reverse dependency edge(s) in lockfile graph → base {base}"

    bonus = Decimal("0")
    bonus_reason = "no direct-production bonus"
    if inputs.direct is True and scope == "production":
        bonus = Decimal("20")
        bonus_reason = "+20 direct production dependency bonus"
    elif inputs.direct is True and scope is None:
        bonus = Decimal("10")
        bonus_reason = "+10 direct dependency bonus (scope unknown)"
    elif inputs.direct is False and scope == "production":
        bonus = Decimal("10")
        bonus_reason = "+10 transitive production dependency bonus"

    value = _clamp(base + bonus)
    return (
        value,
        {
            "value": float(value),
            "source": "lockfile_graph" if dependents is not None else "unknown",
            "unknown": dependents is None,
            "inputs": {
                "dependents_count": dependents if dependents is None else max(0, int(dependents)),
                "base": float(base),
                "bonus": float(bonus),
                "direct": inputs.direct,
                "scope": scope,
            },
        },
        flags,
        unknowns,
        f"C = {value}: {base_reason}; {bonus_reason}.",
    )


def compute_risk(inputs: RiskInputs) -> RiskAssessment:
    """Compute the contextual risk score and a full reproducible explanation."""
    s_value, s_payload, s_flags, s_unknowns, s_sentence = _severity_factor(inputs)
    e_value, e_payload, e_flags, e_unknowns, e_sentence = _exploit_factor(inputs)
    x_value, x_payload, x_flags, x_unknowns, x_sentence = _exposure_factor(inputs)
    c_value, c_payload, c_flags, c_unknowns, c_sentence = _criticality_factor(inputs)

    factors = {"S": s_payload, "E": e_payload, "X": x_payload, "C": c_payload}
    raw_total = (
        WEIGHTS["S"] * s_value
        + WEIGHTS["E"] * e_value
        + WEIGHTS["X"] * x_value
        + WEIGHTS["C"] * c_value
    )
    rounded = raw_total.quantize(Decimal("0.1"), rounding=ROUND_HALF_UP)
    severity = classify_score(rounded)

    flags = tuple(dict.fromkeys([*s_flags, *e_flags, *x_flags, *c_flags]))
    unknowns = tuple(dict.fromkeys([*s_unknowns, *e_unknowns, *x_unknowns, *c_unknowns]))
    total_sentence = (
        f"R = 0.35×{s_value:.1f} + 0.25×{e_value:.1f} + 0.20×{x_value:.1f} + 0.20×{c_value:.1f} "
        f"= {_trim_decimal(raw_total)} → {rounded} "
        f"({severity} priority, bands: Critical 80–100, High 60–79, Medium 35–59, Low 0–34)."
    )
    explanation = (s_sentence, e_sentence, x_sentence, c_sentence, total_sentence)
    if unknowns:
        explanation = (*explanation, "Unknown factors were scored neutrally at 50 and flagged: " + "; ".join(unknowns) + ".")

    return RiskAssessment(
        score=float(rounded),
        severity=severity,
        factors=factors,
        flags=flags,
        unknowns=unknowns,
        explanation=explanation,
    )


SECRET_TIER_SCORES: dict[str, Decimal] = {
    "critical": Decimal("90"),
    "high": Decimal("70"),
    "medium": Decimal("45"),
    "low": Decimal("20"),
}

# Rule-id fragments used to assign a deterministic severity tier to a secret
# finding. Unlisted rules default to "high"; this is documented in the UI.
_SECRET_CRITICAL_FRAGMENTS = (
    "private-key",
    "privatekey",
    "private_key",
    "aws-access-token",
    "aws-secret",
    "gcp-service-account",
    "github-pat",
    "github-app-token",
    "github-fine-grained-pat",
    "github-oauth",
    "github-refresh-token",
    "gitlab-pat",
    "gitlab-ptt",
    "gitlab-rrt",
    "stripe-access-token",
    "slack-bot-token",
    "slack-user-token",
    "npm-access-token",
    "pypi",
    "sendgrid-api-token",
    "twilio-api-key",
    "jwt",
    "digitalocean",
    "datadog",
    "openai-api-key",
    "anthropic",
    "age-secret-key",
    "azure-storage",
    "hashicorp-tf-password",
)
_SECRET_MEDIUM_FRAGMENTS = (
    "generic",
    "password",
    "curl-auth",
    "http-basic-auth",
    "webhook",
    "test",
    "example",
)


def secret_rule_tier(rule_id: str) -> str:
    """Map a Gitleaks rule id onto a deterministic secret severity tier."""
    lowered = (rule_id or "").lower()
    if any(fragment in lowered for fragment in _SECRET_CRITICAL_FRAGMENTS):
        return "critical"
    if any(fragment in lowered for fragment in _SECRET_MEDIUM_FRAGMENTS):
        return "medium"
    return "high"


def compute_secret_risk(tier: str, *, in_test_or_docs: bool) -> RiskAssessment:
    """Risk assessment for a committed-secret finding using the same 4-factor model.

    * S = rule tier score (critical 90 / high 70 / medium 45 / low 20)
    * E = 50 unknown (EPSS does not cover committed secrets; neutral, flagged)
    * X = 100 when the file is regular source, 55 when it is a test/fixture/docs path
    * C = 80 (base 50 + 30 for a credential committed inside the repository)

    A critical-tier credential in regular source therefore scores exactly 80
    (Critical), while the same rule inside a test/docs path scores 71 (High).
    """
    normalized_tier = tier if tier in SECRET_TIER_SCORES else "high"
    s_value = SECRET_TIER_SCORES[normalized_tier]
    e_value = UNKNOWN_FACTOR_VALUE
    x_value = Decimal("55") if in_test_or_docs else Decimal("100")
    c_value = Decimal("80")

    s_payload = {
        "value": float(s_value),
        "source": "secret_rule_tier",
        "unknown": False,
        "inputs": {"tier": normalized_tier},
    }
    e_payload = {
        "value": float(e_value),
        "source": "unknown",
        "unknown": True,
        "inputs": {"epss_status": "not_applicable"},
    }
    x_payload = {
        "value": float(x_value),
        "source": "file_location",
        "unknown": False,
        "inputs": {"in_test_or_docs": in_test_or_docs},
    }
    c_payload = {
        "value": float(c_value),
        "source": "repository_context",
        "unknown": False,
        "inputs": {"base": 50.0, "bonus": 30.0},
    }
    factors = {"S": s_payload, "E": e_payload, "X": x_payload, "C": c_payload}
    raw_total = (
        WEIGHTS["S"] * s_value
        + WEIGHTS["E"] * e_value
        + WEIGHTS["X"] * x_value
        + WEIGHTS["C"] * c_value
    )
    rounded = raw_total.quantize(Decimal("0.1"), rounding=ROUND_HALF_UP)
    severity = classify_score(rounded)
    flags = ("exploit_probability_not_applicable",)
    unknowns = ("E: EPSS exploit probability applies to CVE advisories, not committed secrets",)
    explanation = (
        f"S = {s_value}: secret rule assigned to the {normalized_tier} credential tier.",
        "E = 50 (unknown): EPSS exploit probability applies to CVE advisories, not committed secrets; neutral value applied.",
        f"X = {x_value}: secret located in {'a test, fixture or documentation path' if in_test_or_docs else 'regular source or configuration code'}.",
        "C = 80: credential committed inside the repository (base 50 + 30 direct-repository bonus).",
        f"R = 0.35×{s_value:.1f} + 0.25×{e_value:.1f} + 0.20×{x_value:.1f} + 0.20×{c_value:.1f} "
        f"= {_trim_decimal(raw_total)} → {rounded} "
        f"({severity} priority, bands: Critical 80–100, High 60–79, Medium 35–59, Low 0–34).",
        "Unknown factors were scored neutrally at 50 and flagged: " + "; ".join(unknowns) + ".",
    )
    return RiskAssessment(
        score=float(rounded),
        severity=severity,
        factors=factors,
        flags=flags,
        unknowns=unknowns,
        explanation=explanation,
    )


def risk_from_advisory(
    advisory: Mapping[str, Any],
    *,
    epss_probability: float | None,
    epss_cve: str | None,
    epss_status: str,
    direct: bool | None,
    scope: str | None,
    dependents_count: int | None,
) -> RiskAssessment:
    """Convenience wrapper turning a stored advisory snapshot into RiskInputs."""
    cvss = advisory.get("cvss") if isinstance(advisory.get("cvss"), Mapping) else None
    cvss_base = cvss.get("base_score") if cvss and isinstance(cvss.get("base_score"), (int, float)) else None
    cvss_vector = cvss.get("vector") if cvss and isinstance(cvss.get("vector"), str) else None
    label = advisory.get("severity_label") if isinstance(advisory.get("severity_label"), str) else None
    return compute_risk(
        RiskInputs(
            cvss_base_score=float(cvss_base) if cvss_base is not None else None,
            cvss_vector=cvss_vector,
            advisory_severity_label=label,
            epss_probability=epss_probability,
            epss_cve=epss_cve,
            epss_status=epss_status,
            direct=direct,
            scope=scope,
            dependents_count=dependents_count,
        )
    )
