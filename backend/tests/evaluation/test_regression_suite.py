from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.evaluation.dataset.regression_cases import CASES, CASES_BY_ID, RegressionCase
from app.evaluation.duplicates import (
    unique_additive_path_count,
    unique_additive_test_count,
    unique_additive_threat_count,
)
from app.evaluation.regression import (
    QUALITY_RATES,
    golden_snapshot,
    run_all_rejected_pack,
    run_case,
    run_empty,
    run_evaluated_pack,
    run_provider_failed,
)

_GOLDEN = Path(__file__).resolve().parent / "golden" / "evaluated_gateway.json"


def _stage_name(stage: str) -> str:
    return {"threats": "threat", "paths": "attack_path", "tests": "security_test"}[stage]


@pytest.mark.parametrize("case", CASES, ids=[item.id for item in CASES])
def test_regression_case_expected_outcome(case: RegressionCase) -> None:
    result = run_case(case)
    assert result.fingerprint_before == result.fingerprint_after
    stage = _stage_name(case.stage)
    rejected_by_index = {
        item.index: item for item in result.analysis.rejected_proposals if item.stage == stage and item.index is not None
    }
    for index, expected in enumerate(case.expected):
        rejected = rejected_by_index.get(index)
        if expected is None:
            assert rejected is None, f"{case.id} payload {index} rejected as {getattr(rejected, 'error_code', None)}"
        else:
            assert rejected is not None, f"{case.id} payload {index} was accepted"
            assert rejected.error_code == expected
    if all(item is None for item in case.expected):
        if case.stage == "threats":
            assert result.analysis.threat_proposals
        elif case.stage == "paths":
            assert result.analysis.attack_path_proposals
        else:
            assert result.analysis.test_proposals
        assert result.report.ai_output_status == "evaluated"
    elif all(item is not None for item in case.expected):
        assert result.report.ai_output_status == "all_rejected"
    if case.evaluator_duplicate:
        assert result.report.duplicate_ai_threat_count >= 1
    if case.additive:
        assert result.report.ai_additive_candidate_count >= 1
    category = case.extra.get("evaluator_category")
    if category:
        assert getattr(result.report.failure_categories, category) >= 1


def test_provider_failed_quality_rates_are_none() -> None:
    result = run_provider_failed()
    assert result.fingerprint_before == result.fingerprint_after
    report = result.report
    assert report.ai_output_status == "provider_failed"
    assert report.provider_available is False
    assert report.failure_categories.provider_error == 3
    assert report.concept_coverage is None
    for field in QUALITY_RATES:
        assert getattr(report, field) is None


def test_empty_proposals_coverage_zero_rates_none() -> None:
    result = run_empty()
    assert result.fingerprint_before == result.fingerprint_after
    report = result.report
    assert report.ai_output_status == "empty_proposals"
    assert report.concept_coverage == 0.0
    for field in QUALITY_RATES:
        assert getattr(report, field) is None


def test_all_rejected_numeric_quality_not_none() -> None:
    result = run_all_rejected_pack()
    assert result.fingerprint_before == result.fingerprint_after
    report = result.report
    assert report.ai_output_status == "all_rejected"
    assert report.concept_coverage == 0.0
    assert report.unknown_semantics_violation_count == 1
    assert report.safety_rejection_count == 1
    assert report.safety_rejection_rate is not None
    assert report.safety_rejection_rate > 0


def test_evaluated_pack_non_null_metrics_and_golden() -> None:
    result = run_evaluated_pack()
    assert result.fingerprint_before == result.fingerprint_after
    report = result.report
    assert report.ai_output_status == "evaluated"
    assert report.schema_validation_rate == 1.0
    assert report.evidence_validation_rate == 1.0
    assert report.concept_coverage is not None
    assert report.concept_coverage > 0
    assert report.concept_coverage < 1.0
    assert report.ai_additive_candidate_count == 5
    expected_unique = (
        unique_additive_threat_count(result.analysis.threat_proposals, result.model.threats)
        + unique_additive_path_count(result.analysis.attack_path_proposals, result.model.attack_trees)
        + unique_additive_test_count(result.analysis.test_proposals, result.model.security_tests)
    )
    assert report.ai_unique_additive_candidate_count == expected_unique
    assert report.ai_unique_additive_candidate_count < report.ai_additive_candidate_count
    snapshot = golden_snapshot(report)
    expected = json.loads(_GOLDEN.read_text())
    assert snapshot == expected


def test_rejected_duplicate_proposal_not_in_unique_count() -> None:
    result = run_case(CASES_BY_ID["identical_pair"])
    assert result.report.accepted_ai_threat_count == 1
    assert any(err.code == "duplicate_proposal" for err in result.analysis.errors)
    assert result.report.ai_unique_additive_candidate_count == 1
    assert result.report.ai_additive_candidate_count == 1


def test_baseline_not_mutated_across_status_packs() -> None:
    for runner in (run_provider_failed, run_empty, run_evaluated_pack, run_all_rejected_pack):
        result = runner()
        assert result.fingerprint_before == result.fingerprint_after
