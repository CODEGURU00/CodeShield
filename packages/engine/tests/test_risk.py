"""Deterministic risk scoring tests."""

from __future__ import annotations

from decimal import ROUND_HALF_UP, Decimal

import pytest

from codeshield_engine.risk import (
    FORMULA,
    MODEL_VERSION,
    RiskInputs,
    classify_score,
    compute_risk,
    compute_secret_risk,
    risk_from_advisory,
    secret_rule_tier,
)

WEIGHTS = {"S": Decimal("0.35"), "E": Decimal("0.25"), "X": Decimal("0.20"), "C": Decimal("0.20")}


def _weighted(s: str, e: str, x: str, c: str) -> float:
    raw = WEIGHTS["S"] * Decimal(s) + WEIGHTS["E"] * Decimal(e) + WEIGHTS["X"] * Decimal(x) + WEIGHTS["C"] * Decimal(c)
    return float(raw.quantize(Decimal("0.1"), rounding=ROUND_HALF_UP))


@pytest.mark.parametrize(
    ("score", "expected"),
    [
        (Decimal("100"), "critical"),
        (Decimal("80"), "critical"),
        (Decimal("79.9"), "high"),
        (Decimal("60"), "high"),
        (Decimal("59.9"), "medium"),
        (Decimal("35"), "medium"),
        (Decimal("34.9"), "low"),
        (Decimal("0"), "low"),
        (80, "critical"),
        (35.0, "medium"),
    ],
)
def test_classify_score_bands(score, expected: str) -> None:
    assert classify_score(score) == expected


def test_full_known_inputs_follow_formula_exactly() -> None:
    # S: CVSS 9.8 -> 98.0; E: EPSS 0.4 -> 40.0; X: direct production -> 100;
    # C: 2 reverse deps -> base 25 + 30 = 55, +20 direct-production bonus -> 75.
    assessment = compute_risk(
        RiskInputs(
            cvss_base_score=9.8,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            advisory_severity_label="HIGH",
            epss_probability=0.4,
            epss_cve="CVE-2021-23337",
            epss_status="available",
            direct=True,
            scope="production",
            dependents_count=2,
        )
    )
    assert assessment.score == 79.3  # 34.3 + 10.0 + 20.0 + 15.0
    assert assessment.score == _weighted("98.0", "40.0", "100", "75")
    assert assessment.severity == "high"
    assert assessment.factors["S"]["value"] == 98.0 and assessment.factors["S"]["source"] == "cvss"
    assert assessment.factors["E"]["value"] == 40.0 and assessment.factors["E"]["inputs"]["epss"] == 0.4
    assert assessment.factors["X"]["value"] == 100.0
    assert assessment.factors["C"]["value"] == 75.0
    assert assessment.factors["C"]["inputs"] == {
        "dependents_count": 2,
        "base": 55.0,
        "bonus": 20.0,
        "direct": True,
        "scope": "production",
    }
    assert assessment.flags == ()
    assert assessment.unknowns == ()
    assert "0.35×98.0 + 0.25×40.0 + 0.20×100.0 + 0.20×75.0 = 79.3" in assessment.explanation[-1]

    payload = assessment.to_factors_dict()
    assert payload["model_version"] == MODEL_VERSION
    assert payload["formula"] == FORMULA
    assert payload["weights"] == {"S": 0.35, "E": 0.25, "X": 0.2, "C": 0.2}
    assert payload["score"] == 79.3 and payload["severity"] == "high"
    assert set(payload["factors"]) == {"S", "E", "X", "C"}
    # Reproducible: identical inputs -> identical payload.
    again = compute_risk(
        RiskInputs(
            cvss_base_score=9.8,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            advisory_severity_label="HIGH",
            epss_probability=0.4,
            epss_cve="CVE-2021-23337",
            epss_status="available",
            direct=True,
            scope="production",
            dependents_count=2,
        )
    )
    assert again.to_factors_dict() == payload


def test_worst_case_reaches_critical() -> None:
    assessment = compute_risk(
        RiskInputs(
            cvss_base_score=10.0,
            epss_probability=0.95,
            epss_status="available",
            direct=True,
            scope="production",
            dependents_count=5,
        )
    )
    # 35 + 23.75 + 20 + 20 = 98.75 -> 98.8
    assert assessment.score == 98.8
    assert assessment.severity == "critical"


def test_missing_evidence_is_unknown_never_safe() -> None:
    assessment = compute_risk(RiskInputs())
    assert assessment.score == 50.0
    assert assessment.severity == "medium"
    assert set(assessment.flags) == {
        "severity_unknown",
        "epss_unknown",
        "exposure_context_unavailable",
        "criticality_graph_unavailable",
    }
    assert len(assessment.unknowns) == 4
    for key in ("S", "E", "X", "C"):
        assert assessment.factors[key]["value"] == 50.0
        assert assessment.factors[key]["unknown"] is True
        assert assessment.factors[key]["source"] == "unknown"
    assert any("not treated as safe" in line for line in assessment.explanation)
    assert "Unknown factors were scored neutrally at 50 and flagged" in assessment.explanation[-1]


@pytest.mark.parametrize(
    ("label", "expected"),
    [("CRITICAL", 90.0), ("HIGH", 70.0), ("MEDIUM", 45.0), ("LOW", 20.0), ("", 50.0), ("UNKNOWN", 50.0)],
)
def test_advisory_label_mapping_when_no_cvss(label: str, expected: float) -> None:
    assessment = compute_risk(
        RiskInputs(
            advisory_severity_label=label or None,
            epss_probability=0.1,
            epss_status="available",
            direct=True,
            scope="production",
            dependents_count=0,
        )
    )
    assert assessment.factors["S"]["value"] == expected
    if expected == 50.0:
        assert "severity_unknown" in assessment.flags
        assert assessment.factors["S"]["source"] == "unknown"
    else:
        assert assessment.factors["S"]["source"] == "advisory_label"
    # X=100 direct production, E=10, C=45 (25 + 20)
    assert assessment.score == _weighted(str(expected), "10.0", "100", "45")


def test_cvss_takes_precedence_over_label() -> None:
    assessment = compute_risk(
        RiskInputs(cvss_base_score=5.0, advisory_severity_label="CRITICAL", epss_status="no_cve")
    )
    assert assessment.factors["S"]["value"] == 50.0
    assert assessment.factors["S"]["source"] == "cvss"
    assert "epss_no_cve" in assessment.flags


def test_epss_unknown_flags_depend_on_status() -> None:
    base = dict(direct=True, scope="production", dependents_count=0, cvss_base_score=7.0)
    no_cve = compute_risk(RiskInputs(**base, epss_status="no_cve"))
    unavailable = compute_risk(RiskInputs(**base, epss_status="unavailable"))
    not_returned = compute_risk(RiskInputs(**base, epss_status="not_returned"))
    for item, flag in ((no_cve, "epss_no_cve"), (unavailable, "epss_unavailable"), (not_returned, "epss_unknown")):
        assert flag in item.flags
        assert item.factors["E"]["value"] == 50.0 and item.factors["E"]["unknown"] is True
    assert no_cve.score == unavailable.score == not_returned.score == _weighted("70.0", "50.0", "100", "45")


def test_epss_probability_is_clamped_and_rounded() -> None:
    over = compute_risk(RiskInputs(epss_probability=1.7, epss_status="available"))
    assert over.factors["E"]["value"] == 100.0 and over.factors["E"]["unknown"] is False
    under = compute_risk(RiskInputs(epss_probability=-0.2, epss_status="available"))
    assert under.factors["E"]["value"] == 0.0
    fractional = compute_risk(RiskInputs(epss_probability=0.1234, epss_status="available", epss_cve="CVE-2020-0001"))
    assert fractional.factors["E"]["value"] == 12.3
    assert fractional.factors["E"]["inputs"]["cve"] == "CVE-2020-0001"


def test_cvss_is_clamped_to_valid_range() -> None:
    assert compute_risk(RiskInputs(cvss_base_score=12.5)).factors["S"]["value"] == 100.0
    assert compute_risk(RiskInputs(cvss_base_score=-1)).factors["S"]["value"] == 0.0


@pytest.mark.parametrize(
    ("direct", "scope", "expected_x", "expected_flags"),
    [
        (True, "production", 100.0, set()),
        (True, "development", 45.0, set()),
        (True, None, 85.0, {"scope_unknown"}),
        (False, "production", 70.0, set()),
        (False, "development", 25.0, set()),
        (False, None, 55.0, {"scope_unknown"}),
        (None, None, 50.0, {"exposure_context_unavailable"}),
    ],
)
def test_exposure_factor_matrix(direct, scope, expected_x: float, expected_flags: set[str]) -> None:
    assessment = compute_risk(RiskInputs(direct=direct, scope=scope))
    assert assessment.factors["X"]["value"] == expected_x
    flags = {flag for flag in assessment.flags if flag.startswith(("scope_", "exposure_"))}
    assert flags == expected_flags


@pytest.mark.parametrize(
    ("dependents", "direct", "scope", "expected_c", "unknown"),
    [
        (None, None, None, 50.0, True),
        (None, True, "production", 70.0, True),
        (None, True, None, 60.0, True),
        (0, True, "production", 45.0, False),
        (0, True, "development", 25.0, False),
        (0, True, None, 35.0, False),
        (2, True, "production", 75.0, False),
        (3, False, "production", 80.0, False),  # 25 + 45 + 10
        (4, False, None, 85.0, False),  # 25 + 60
        (9, True, "production", 100.0, False),  # clamped (25 + 75 + 20 = 120)
    ],
)
def test_criticality_factor_matrix(dependents, direct, scope, expected_c: float, unknown: bool) -> None:
    inputs = RiskInputs(dependents_count=dependents, direct=direct, scope=scope)
    assessment = compute_risk(inputs)
    assert assessment.factors["C"]["value"] == expected_c
    assert assessment.factors["C"]["unknown"] is unknown
    if dependents is None:
        assert "criticality_graph_unavailable" in assessment.flags
    else:
        assert "criticality_graph_unavailable" not in assessment.flags


def test_round_half_up_rounding_is_used() -> None:
    # 0.35*50 + 0.25*33.4 + 0.20*50 + 0.20*50 = 17.5 + 8.35 + 10 + 10 = 45.85
    # Half-up -> 45.9 (banker's rounding would give 45.8).
    assessment = compute_risk(RiskInputs(epss_probability=0.334, epss_status="available"))
    assert assessment.factors["E"]["value"] == 33.4
    assert assessment.score == 45.9
    assert assessment.severity == "medium"


def test_risk_from_advisory_wrapper() -> None:
    advisory = {
        "severity_label": "MEDIUM",
        "cvss": {"version": "3.1", "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "base_score": 7.5},
    }
    assessment = risk_from_advisory(
        advisory,
        epss_probability=0.2,
        epss_cve="CVE-2024-0001",
        epss_status="available",
        direct=False,
        scope="production",
        dependents_count=1,
    )
    assert assessment.factors["S"]["value"] == 75.0
    assert assessment.factors["S"]["inputs"]["cvss_vector"] == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
    # C: base 25 + 15*min(1, 5) = 40, +10 transitive-production bonus = 50.
    assert assessment.factors["C"]["value"] == 50.0
    assert assessment.score == _weighted("75.0", "20.0", "70", "50") == 55.3
    # Malformed advisory snapshots degrade to unknown instead of raising.
    degraded = risk_from_advisory(
        {"severity_label": None, "cvss": "junk"},
        epss_probability=None,
        epss_cve=None,
        epss_status="no_cve",
        direct=None,
        scope=None,
        dependents_count=None,
    )
    assert degraded.factors["S"]["unknown"] is True
    assert degraded.score == 50.0


def test_secret_rule_tier_mapping() -> None:
    assert secret_rule_tier("github-pat") == "critical"
    assert secret_rule_tier("aws-access-token") == "critical"
    assert secret_rule_tier("private-key") == "critical"
    assert secret_rule_tier("stripe-access-token") == "critical"
    assert secret_rule_tier("generic-api-key") == "medium"
    assert secret_rule_tier("generic-password") == "medium"
    assert secret_rule_tier("http-basic-auth") == "medium"
    assert secret_rule_tier("company-custom-rule") == "high"
    assert secret_rule_tier("") == "high"


def test_secret_risk_scoring_and_bands() -> None:
    critical_source = compute_secret_risk("critical", in_test_or_docs=False)
    # 0.35*90 + 0.25*50 + 0.20*100 + 0.20*80 = 31.5 + 12.5 + 20 + 16 = 80.0
    assert critical_source.score == 80.0
    assert critical_source.severity == "critical"
    assert "E" in critical_source.factors and critical_source.factors["E"]["unknown"] is True
    assert "exploit_probability_not_applicable" in critical_source.flags

    critical_fixture = compute_secret_risk("critical", in_test_or_docs=True)
    # 31.5 + 12.5 + 11 + 16 = 71.0
    assert critical_fixture.score == 71.0
    assert critical_fixture.severity == "high"

    high_source = compute_secret_risk("high", in_test_or_docs=False)
    # 24.5 + 12.5 + 20 + 16 = 73.0
    assert high_source.score == 73.0 and high_source.severity == "high"

    medium_fixture = compute_secret_risk("medium", in_test_or_docs=True)
    # 15.75 + 12.5 + 11 + 16 = 55.25 -> 55.3
    assert medium_fixture.score == 55.3 and medium_fixture.severity == "medium"

    low_source = compute_secret_risk("low", in_test_or_docs=False)
    # 7.0 + 12.5 + 20 + 16 = 55.5
    assert low_source.score == 55.5 and low_source.severity == "medium"

    unknown_tier = compute_secret_risk("weird-tier", in_test_or_docs=False)
    assert unknown_tier.score == high_source.score  # unknown tiers default to "high"

    payload = critical_source.to_factors_dict()
    assert payload["model_version"] == MODEL_VERSION
    assert payload["factors"]["C"]["inputs"] == {"base": 50.0, "bonus": 30.0}
    assert payload["score"] == 80.0
