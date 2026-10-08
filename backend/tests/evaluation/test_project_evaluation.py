from __future__ import annotations

import inspect
import json

import pytest

from app.evaluation import project_evaluation as project_eval_module
from app.evaluation.baseline import contains_ai_quality_fields
from app.evaluation.project_evaluation import (
    GATEWAY_EXPECTED_COUNTS,
    GATEWAY_REFERENCE_VERSION,
    GATEWAY_SCENARIO_ID,
    SCHEMA_VERSION,
    evaluate_project_scenario,
    list_project_eval_cases,
)
from app.evaluation.reports import format_project_evaluation_summary, project_evaluation_to_json
from app.model.drift import DriftStatus


def test_gateway_baseline_matches() -> None:
    result = evaluate_project_scenario("connected_sensor_gateway_analysis_only")
    expected = GATEWAY_EXPECTED_COUNTS[(GATEWAY_SCENARIO_ID, GATEWAY_REFERENCE_VERSION)]
    actual = result.analysis.actual_counts.model_dump()
    assert result.scenario_id == GATEWAY_SCENARIO_ID
    assert result.schema_version == SCHEMA_VERSION
    assert result.analysis.reference_version == GATEWAY_REFERENCE_VERSION
    assert actual == expected
    assert result.analysis.baseline_match is True
    assert result.analysis.analysis_status == "expected_count_match"
    assert result.passed


def test_analysis_only_project_evaluation() -> None:
    result = evaluate_project_scenario("connected_sensor_gateway_analysis_only")
    assert result.drift.drift_enabled is False
    assert result.drift.finding_count == 0
    assert result.analysis.actual_counts.attack_surface_count == 15
    assert result.analysis.actual_counts.threat_count == 58
    assert result.analysis.actual_counts.attack_tree_count == 58
    assert result.analysis.actual_counts.security_test_count == 117
    assert result.analysis.actual_counts.validation_result_count == 117
    assert result.passed


def test_matching_observed_configuration() -> None:
    result = evaluate_project_scenario("connected_sensor_gateway_matching_config")
    assert result.drift.drift_enabled is True
    assert result.drift.finding_count == 0
    assert result.analysis.baseline_match is True
    assert result.analysis.actual_counts.model_dump() == GATEWAY_EXPECTED_COUNTS[
        (GATEWAY_SCENARIO_ID, GATEWAY_REFERENCE_VERSION)
    ]
    assert result.passed


def test_https_http_drift() -> None:
    result = evaluate_project_scenario("https_http_mismatch")
    assert result.drift.drift_enabled is True
    assert result.drift.finding_count == 2
    assert sorted(result.drift.finding_properties) == ["encryption", "protocol"]
    assert result.analysis.analysis_status == "populated"
    assert result.analysis.actual_counts.attack_surface_count > 0
    assert result.drift.evidence_valid is True
    assert result.drift.reasons_valid is True
    assert result.drift.candidate_status is True
    assert result.drift.conservative_confidence is True
    assert result.passed


def test_unknown_observed_encryption() -> None:
    result = evaluate_project_scenario("https_unknown_encryption")
    assert result.drift.drift_enabled is True
    assert result.drift.finding_count == 0
    assert "encryption" not in result.drift.finding_properties
    assert result.passed


def test_omitted_observed_encryption() -> None:
    result = evaluate_project_scenario("https_omitted_encryption")
    assert result.drift.drift_enabled is True
    assert result.drift.finding_count == 0
    assert result.drift.no_invented_disabled is True
    assert "disabled" not in json.dumps(result.drift.finding_properties)
    assert result.passed


def test_unmatched_ids() -> None:
    result = evaluate_project_scenario("https_unmatched_ids")
    assert result.drift.drift_enabled is True
    assert result.drift.finding_count == 0
    assert result.passed


def test_structural_invariants() -> None:
    result = evaluate_project_scenario("connected_sensor_gateway_analysis_only")
    invariants = result.invariants
    assert invariants.trees_correspond_to_threats
    assert invariants.tests_reference_valid_threats_and_targets
    assert invariants.results_correspond_to_tests
    assert invariants.threats_remain_candidate
    assert invariants.no_unsupported_entity_references
    assert invariants.passed


def test_evidence_integrity() -> None:
    result = evaluate_project_scenario("https_http_mismatch")
    assert result.invariants.evidence_integrity is True
    payload = json.loads(project_evaluation_to_json(result))
    assert payload["drift"]["evidence_valid"] is True
    assert result.drift.candidate_status is True
    assert DriftStatus.candidate.value == "candidate"


def test_repeatability() -> None:
    first = evaluate_project_scenario("connected_sensor_gateway_matching_config")
    second = evaluate_project_scenario("connected_sensor_gateway_matching_config")
    assert first.deterministic_repeatability.passed
    assert first.model_dump(mode="json") == second.model_dump(mode="json")
    assert first.analysis.canonical_fingerprint == second.analysis.canonical_fingerprint


def test_no_ai_or_provider_calls(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("AI invoked")

    monkeypatch.setattr("app.ai.reasoning.run_ai_analysis", boom)
    monkeypatch.setattr("app.ai.provider.GeminiProvider.generate_structured", boom)
    monkeypatch.setattr("app.ai.provider.NVIDIAKimiProvider.generate_structured", boom)
    for case_id in list_project_eval_cases():
        evaluate_project_scenario(case_id)
    source = inspect.getsource(project_eval_module)
    assert "gemini" not in source.lower()
    assert "nvidia" not in source.lower()
    assert "httpx" not in source.lower()
    assert "provider" not in source.lower()


def test_summary_avoids_accuracy_claims() -> None:
    result = evaluate_project_scenario("connected_sensor_gateway_analysis_only")
    summary = format_project_evaluation_summary(result)
    text = summary.lower() + project_evaluation_to_json(result).lower()
    assert "accurac" not in text
    assert "precision" not in text
    assert "recall" not in text
    assert "vulnerabilit" not in text
    payload = json.loads(project_evaluation_to_json(result))
    assert not contains_ai_quality_fields(payload)
    assert payload["schema_version"] == SCHEMA_VERSION
