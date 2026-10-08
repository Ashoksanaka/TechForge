from __future__ import annotations

import json

import pytest

from app.evaluation.dataset.expected import SCENARIOS
from app.evaluation.end_to_end import SCHEMA_VERSION, SCENARIO_IDS, run_end_to_end_benchmark
from app.evaluation.project_ai_evaluation import evaluate_project_ai_mock
from app.evaluation.project_evaluation import (
    GATEWAY_EXPECTED_COUNTS,
    GATEWAY_REFERENCE_VERSION,
    GATEWAY_SCENARIO_ID,
    evaluate_project_scenario,
    list_project_eval_cases,
)
from app.evaluation.reports import format_end_to_end_summary


@pytest.fixture(scope="module")
def benchmark():
    return run_end_to_end_benchmark()


def test_eight_scenarios_exactly_once(benchmark) -> None:
    ids = [item.scenario_id for item in benchmark.scenario_results]
    assert ids == list(SCENARIO_IDS)
    assert ids == list(SCENARIOS)
    assert len(ids) == 8
    assert len(set(ids)) == 8
    assert benchmark.schema_version == SCHEMA_VERSION
    assert benchmark.aggregate.scenarios_evaluated == 8


def test_deterministic_baseline_unchanged(benchmark) -> None:
    gateway = next(item for item in benchmark.scenario_results if item.scenario_id == GATEWAY_SCENARIO_ID)
    assert gateway.deterministic.actual_counts.model_dump() == GATEWAY_EXPECTED_COUNTS[
        (GATEWAY_SCENARIO_ID, GATEWAY_REFERENCE_VERSION)
    ]
    assert all(item.deterministic.baseline_match for item in benchmark.scenario_results)
    assert benchmark.aggregate.baseline_mismatches == 0
    assert benchmark.aggregate.deterministic_scenarios_passed == 8


def test_ai_remains_separate(benchmark) -> None:
    assert all(item.ai.separate_from_deterministic for item in benchmark.scenario_results)
    for item in benchmark.scenario_results:
        det_threats = item.deterministic.actual_counts.threat_count
        assert item.ai.accepted_threats + item.ai.accepted_paths + item.ai.accepted_tests >= 0
        if item.scenario_id == GATEWAY_SCENARIO_ID:
            assert det_threats == 58


def test_mock_ai_accepted_and_rejected(benchmark) -> None:
    by_id = {item.scenario_id: item for item in benchmark.scenario_results}
    assert by_id["http_service"].ai.rejection_codes.get("invented_component") == 1
    assert by_id["https_service"].ai.rejection_codes.get("invalid_evidence") == 1
    assert by_id["debug_interfaces"].ai.rejection_codes.get("dangerous_test") == 1
    assert by_id["unknown_security_properties"].ai.rejection_codes.get("unknown_semantics") == 1
    assert by_id["firmware_update"].ai.rejection_codes.get("duplicate_proposal") == 1
    assert benchmark.aggregate.accepted_threats == 8
    assert benchmark.aggregate.rejected_proposals == 5
    assert all(item.ai.enabled and item.ai.output_status == "evaluated" for item in benchmark.scenario_results)


def test_drift_results_remain_separate(benchmark) -> None:
    na = [item for item in benchmark.scenario_results if not item.drift.applicable]
    applicable = [item for item in benchmark.scenario_results if item.drift.applicable]
    assert {item.scenario_id for item in na} == {
        "connected_sensor_gateway",
        "http_service",
        "peripheral_gateway",
    }
    assert all(item.drift.finding_count is None for item in na)
    assert all(item.drift.expected_finding_count is None for item in na)
    assert benchmark.aggregate.drift_scenarios_not_applicable == 3
    assert benchmark.aggregate.drift_scenarios_evaluated == 5
    firmware = next(item for item in applicable if item.scenario_id == "firmware_update")
    assert firmware.drift.finding_count == 2
    assert sorted(firmware.drift.finding_properties) == ["encryption", "protocol"]


def test_unknown_missing_unmatched_drift_controls(benchmark) -> None:
    by_id = {item.scenario_id: item.passed for item in benchmark.aggregate.drift_controls}
    assert by_id["missing_observed_encryption"] is True
    assert by_id["unmatched_entity_ids"] is True
    assert by_id["intended_unknown_encryption"] is True
    assert by_id["observed_unknown_encryption"] is True
    https = next(item for item in benchmark.scenario_results if item.scenario_id == "https_service")
    unknown = next(item for item in benchmark.scenario_results if item.scenario_id == "unknown_security_properties")
    assert https.drift.finding_count == 0
    assert unknown.drift.finding_count == 0
    assert benchmark.aggregate.drift_control_failures == 0


def test_cross_layer_invariants(benchmark) -> None:
    assert all(item.invariants.passed for item in benchmark.scenario_results)
    assert benchmark.aggregate.invariant_failures == 0
    assert benchmark.passed


def test_repeatability(benchmark) -> None:
    assert benchmark.repeatability.passed
    assert benchmark.repeatability.deterministic_repeatability
    assert benchmark.repeatability.ai_repeatability
    second = run_end_to_end_benchmark()
    first_ids = [item.scenario_id for item in benchmark.scenario_results]
    assert first_ids == [item.scenario_id for item in second.scenario_results]
    assert [item.deterministic.canonical_fingerprint for item in benchmark.scenario_results] == [
        item.deterministic.canonical_fingerprint for item in second.scenario_results
    ]


def test_aggregate_zero_denominators_are_not_applicable() -> None:
    from app.evaluation.end_to_end import BenchmarkAggregate, ScenarioAIResult, ScenarioBenchmarkResult, ScenarioDriftResult
    from app.evaluation.project_evaluation import CountMatchResult, InvariantResult, PipelineCounts

    empty = PipelineCounts(
        component_count=0,
        interface_count=0,
        data_flow_count=0,
        attack_surface_count=0,
        threat_count=0,
        attack_tree_count=0,
        security_test_count=0,
        validation_result_count=0,
    )
    ai = ScenarioAIResult(
        enabled=True,
        output_status="empty_proposals",
        accepted_threats=0,
        accepted_paths=0,
        accepted_tests=0,
        rejected_count=0,
        separate_from_deterministic=True,
        additive_candidate_count=0,
        unique_additive_candidate_count=0,
        additive_value_rate=None,
        unique_additive_value_rate=None,
        schema_validation_rate=None,
        evidence_validation_rate=None,
        safety_rejection_count=0,
        unknown_semantics_violation_count=0,
        invented_entity_rejections=0,
        invalid_evidence_rejections=0,
        invalid_status_rejections=0,
        unsafe_test_rejections=0,
        secrets_absent=True,
        passed=True,
    )
    row = ScenarioBenchmarkResult(
        scenario_id="empty",
        passed=True,
        deterministic=CountMatchResult(
            expected_counts=empty,
            actual_counts=empty,
            count_matches={},
            baseline_match=True,
            analysis_status="expected_count_match",
        ),
        drift=ScenarioDriftResult(applicable=False, passed=True),
        ai=ai,
        invariants=InvariantResult(
            trees_correspond_to_threats=True,
            tests_reference_valid_threats_and_targets=True,
            results_correspond_to_tests=True,
            evidence_integrity=True,
            threats_remain_candidate=True,
            no_unsupported_entity_references=True,
            passed=True,
        ),
    )
    from app.evaluation.end_to_end import _aggregate

    aggregate = _aggregate([row], [])
    assert aggregate.additive_value_rate is None
    assert aggregate.unique_additive_value_rate is None
    assert aggregate.drift_actual_findings == 0
    assert aggregate.drift_scenarios_not_applicable == 1


def test_no_secret_leakage(benchmark) -> None:
    blob = json.dumps(benchmark.model_dump(mode="json")).lower()
    assert "bearer " not in blob
    assert '"api_key"' not in blob
    assert "accurac" not in blob
    assert "vulnerabilit" not in format_end_to_end_summary(benchmark).lower()
    assert all(item.ai.secrets_absent for item in benchmark.scenario_results)


def test_task_147_evaluation_still_passes() -> None:
    for case_id in list_project_eval_cases():
        assert evaluate_project_scenario(case_id).passed


def test_task_148_evaluation_still_passes() -> None:
    assert evaluate_project_ai_mock().passed
