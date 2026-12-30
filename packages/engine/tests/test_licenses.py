"""License classification tests."""

from __future__ import annotations

import pytest

from codeshield_engine.licenses import (
    LICENSE_PERMISSIVE,
    LICENSE_STRONG_COPYLEFT,
    LICENSE_UNKNOWN,
    LICENSE_WEAK_COPYLEFT,
    assess_licenses,
    summarize_licenses,
)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (["MIT"], LICENSE_PERMISSIVE),
        (["MIT License"], LICENSE_PERMISSIVE),
        (["The MIT License"], LICENSE_PERMISSIVE),
        (["Apache-2.0"], LICENSE_PERMISSIVE),
        (["Apache License, Version 2.0"], LICENSE_PERMISSIVE),
        (["Apache 2.0"], LICENSE_PERMISSIVE),
        (["BSD-3-Clause"], LICENSE_PERMISSIVE),
        (["New BSD"], LICENSE_PERMISSIVE),
        (["ISC"], LICENSE_PERMISSIVE),
        (["Unlicense"], LICENSE_PERMISSIVE),
        (["MPL-2.0"], LICENSE_WEAK_COPYLEFT),
        (["Mozilla Public License 2.0"], LICENSE_WEAK_COPYLEFT),
        (["LGPL-2.1-only"], LICENSE_WEAK_COPYLEFT),
        (["LGPL-3.0-or-later"], LICENSE_WEAK_COPYLEFT),
        (["lgplv3"], LICENSE_WEAK_COPYLEFT),
        (["EPL-2.0"], LICENSE_WEAK_COPYLEFT),
        (["GPL-2.0-only"], LICENSE_STRONG_COPYLEFT),
        (["GPL-3.0-or-later"], LICENSE_STRONG_COPYLEFT),
        (["GPLv3"], LICENSE_STRONG_COPYLEFT),
        (["GPL-2.0+"], LICENSE_STRONG_COPYLEFT),
        (["AGPL-3.0-only"], LICENSE_STRONG_COPYLEFT),
        (["AGPLv3"], LICENSE_STRONG_COPYLEFT),
        (["SSPL-1.0"], LICENSE_STRONG_COPYLEFT),
    ],
)
def test_single_license_classification(raw: list[str], expected: str) -> None:
    assessment = assess_licenses(raw)
    assert assessment.category == expected, assessment.summary
    assert assessment.needs_review is (expected == LICENSE_UNKNOWN)
    assert assessment.tokens and assessment.tokens[0].category == expected
    assert assessment.raw == tuple(raw)


@pytest.mark.parametrize(
    "raw",
    [
        [],
        None,
        [""],
        ["   "],
        ["Proprietary"],
        ["Custom License"],
        ["LicenseRef-Acme-Internal"],
        ["Elastic-2.0"],
        ["BUSL-1.1"],
        ["Commons Clause"],
        ["WTFPL-unknown"],  # not recognized as a known id
    ],
)
def test_unknown_and_review_only_licenses_need_review(raw: list[str] | None) -> None:
    assessment = assess_licenses(raw)
    assert assessment.category == LICENSE_UNKNOWN
    assert assessment.needs_review is True
    assert "review" in assessment.summary.lower()


def test_source_available_licenses_are_never_permissive() -> None:
    for value in ("Elastic-2.0", "BUSL-1.1", "Commons Clause"):
        assessment = assess_licenses([value])
        assert assessment.category == LICENSE_UNKNOWN
        assert assessment.needs_review is True
        assert any("legal review" in token.evidence.lower() or "review" in token.evidence.lower() for token in assessment.tokens)


def test_or_picks_least_restrictive_branch_and_keeps_evidence() -> None:
    assessment = assess_licenses(["MIT OR GPL-3.0-only"])
    assert assessment.category == LICENSE_PERMISSIVE
    assert assessment.needs_review is False
    assert assessment.expressions is True
    assert {t.normalized for t in assessment.tokens} == {"MIT", "GPL-3.0-only"}
    assert len(assessment.tokens) == 2

    dual = assess_licenses(["Apache-2.0 OR MPL-2.0"])
    assert dual.category == LICENSE_PERMISSIVE


def test_and_picks_most_restrictive_branch() -> None:
    assert assess_licenses(["MIT AND GPL-3.0-only"]).category == LICENSE_STRONG_COPYLEFT
    assert assess_licenses(["MIT AND MPL-2.0"]).category == LICENSE_WEAK_COPYLEFT
    assert assess_licenses(["(MIT OR Apache-2.0) AND GPL-2.0-only"]).category == LICENSE_STRONG_COPYLEFT
    assert assess_licenses(["(MIT OR Apache-2.0) AND MPL-2.0"]).category == LICENSE_WEAK_COPYLEFT


def test_unknown_inside_expression_keeps_result_unknown() -> None:
    assessment = assess_licenses(["MIT OR LicenseRef-Custom"])
    assert assessment.category == LICENSE_UNKNOWN
    assert assessment.needs_review is True
    assert len(assessment.tokens) == 2
    assert assessment.tokens[0].category == LICENSE_PERMISSIVE
    assert assessment.tokens[1].category == LICENSE_UNKNOWN
    assert "could not be classified" in assessment.summary.lower()


def test_expression_with_exception_clause() -> None:
    assessment = assess_licenses(["GPL-2.0-only WITH Classpath-exception-2.0"])
    assert assessment.category == LICENSE_STRONG_COPYLEFT
    assert assessment.tokens[0].raw == "GPL-2.0-only WITH Classpath-exception-2.0"
    assert "Classpath-exception-2.0" in assessment.tokens[0].evidence
    # An exception on a permissive base license keeps the base category but
    # records the exception as evidence.
    mit_exc = assess_licenses(["MIT WITH Some-exception"])
    assert mit_exc.category == LICENSE_PERMISSIVE
    assert "Some-exception" in mit_exc.tokens[0].evidence


def test_unbalanced_parentheses_degrade_to_unknown() -> None:
    assessment = assess_licenses(["(MIT OR Apache-2.0"])
    assert assessment.category == LICENSE_UNKNOWN
    assert assessment.needs_review is True


def test_multiple_license_fields() -> None:
    assert assess_licenses(["MIT", "Apache-2.0"]).category == LICENSE_PERMISSIVE
    assert assess_licenses(["MIT", "GPL-3.0-only"]).category == LICENSE_STRONG_COPYLEFT
    assert assess_licenses(["MIT", "Custom-Thing"]).category == LICENSE_UNKNOWN


def test_summarize_and_to_dict() -> None:
    items = [
        assess_licenses(["MIT"]),
        assess_licenses(["Apache-2.0"]),
        assess_licenses(["MPL-2.0"]),
        assess_licenses(["GPL-3.0-only"]),
        assess_licenses([]),
    ]
    assert summarize_licenses(items) == {
        LICENSE_PERMISSIVE: 2,
        LICENSE_WEAK_COPYLEFT: 1,
        LICENSE_STRONG_COPYLEFT: 1,
        LICENSE_UNKNOWN: 1,
    }
    payload = items[3].to_dict()
    assert payload["category"] == LICENSE_STRONG_COPYLEFT
    assert payload["category_label"] == "Strong copyleft"
    assert payload["tokens"][0]["normalized"] == "GPL-3.0-only"
    assert "legal advice" not in payload["summary"].lower()
    assert len(items[0].summary) <= 500
