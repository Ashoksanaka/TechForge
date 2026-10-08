from __future__ import annotations

import inspect

import pytest
from pydantic import ValidationError

from app.evaluation.ai_ground_truth import REVIEWED_THREAT_CONCEPTS, TASK_1_66_ITEM_IDS
from app.evaluation.ai_ground_truth_evaluation import evaluate_ground_truth_catalog
from app.evaluation.dataset.expected import SCENARIOS
from app.evaluation.end_to_end import run_end_to_end_benchmark
from app.evaluation.project_ai_evaluation import evaluate_project_ai_mock
from app.evaluation.project_evaluation import GATEWAY_SCENARIO_ID, evaluate_project_scenario, list_project_eval_cases
from app.evaluation.reports import format_unified_research_summary
from app.evaluation.tropic_ai_evaluation import evaluate_tropic_ai_mock
from app.evaluation.tropic_ai_grounded_impact import evaluate_tropic_ai_grounded_impact
from app.evaluation.tropic_ai_impact_evaluation import GATEWAY_AI_CONTEXT_RECORD_IDS, evaluate_tropic_ai_impact
from app.evaluation.tropic_applicability_evaluation import evaluate_tropic_applicability
from app.evaluation.tropic_applicability_evaluation_v2 import evaluate_tropic_applicability_v2
from app.evaluation.tropic_applicability_holdout import HOLDOUT_REFERENCES, evaluate_tropic_applicability_holdout
from app.evaluation.tropic_applicability_matrix import MATRIX_CASES, evaluate_tropic_applicability_matrix
from app.evaluation.tropic_context_evaluation import evaluate_tropic_ai_context
from app.evaluation.tropic_project_ai_evaluation import evaluate_tropic_project_ai_integration
from app.evaluation.tropic_retrieval_diagnostics import evaluate_tropic_retrieval_diagnostics_scenario
from app.evaluation.tropic_retrieval_evaluation import GATEWAY_CURRENT_RECORD_IDS, evaluate_tropic_retrieval_scenario
from app.evaluation.unified_research_benchmark import (
    SCHEMA_VERSION,
    UnifiedResearchBenchmark,
    evaluate_unified_research_benchmark,
)


@pytest.fixture(scope="module")
def benchmark() -> UnifiedResearchBenchmark:
    return evaluate_unified_research_benchmark()


def test_schema_eight_scenarios_and_no_winner(benchmark: UnifiedResearchBenchmark) -> None:
    with pytest.raises(ValidationError):
        UnifiedResearchBenchmark(
            aggregate=benchmark.aggregate,
            research_questions=benchmark.research_questions,
            invariants_ok=True,
            repeatability=True,
            passed=False,
            extra_field="no",  # type: ignore[call-arg]
        )
    assert benchmark.schema_version == SCHEMA_VERSION
    assert benchmark.schema_version == "unified_research_benchmark_v1"
    assert [item.scenario_id for item in benchmark.scenarios] == list(SCENARIOS)
    assert benchmark.declared_winner is False
    assert benchmark.fixture == "impact_grounded_mock_for"
    assert benchmark.passed is True
    assert benchmark.repeatability is True
    assert "improvement" not in inspect.getsource(evaluate_unified_research_benchmark).lower()
    summary = format_unified_research_summary(benchmark)
    assert "winner=False" in summary
    assert "better" not in summary.lower()


def test_gateway_invariants_and_context(benchmark: UnifiedResearchBenchmark) -> None:
    gateway = next(item for item in benchmark.scenarios if item.scenario_id == GATEWAY_SCENARIO_ID)
    counts = gateway.deterministic.counts
    assert (
        counts.component_count,
        counts.interface_count,
        counts.data_flow_count,
        counts.attack_surface_count,
        counts.threat_count,
        counts.attack_tree_count,
        counts.security_test_count,
        counts.validation_result_count,
    ) == (6, 4, 8, 15, 58, 58, 117, 117)
    assert gateway.tropic_retrieval.candidate_count == 12
    assert gateway.tropic_retrieval.candidate_record_ids == GATEWAY_CURRENT_RECORD_IDS
    assert gateway.tropic_applicability.direct_count == 4
    assert gateway.tropic_applicability.conditional_count == 3
    assert gateway.tropic_applicability.not_relevant_count == 5
    assert gateway.ai_context.context_record_ids == GATEWAY_AI_CONTEXT_RECORD_IDS
    assert gateway.ai_context.leakage_count == 0
    assert "software:bus_contention" not in gateway.ai_context.context_record_ids
    assert all(not item.startswith("fido:") for item in gateway.ai_context.context_record_ids)


def test_drift_not_evaluated_vs_mapped(benchmark: UnifiedResearchBenchmark) -> None:
    by_id = {item.scenario_id: item.drift for item in benchmark.scenarios}
    assert by_id["connected_sensor_gateway"].status == "not_evaluated"
    assert by_id["http_service"].status == "not_evaluated"
    assert by_id["https_service"].status == "evaluated"
    assert by_id["firmware_update"].status == "evaluated"
    assert all(item.deterministic_invariant for item in benchmark.scenarios)


def test_gt_classes_and_attribution(benchmark: UnifiedResearchBenchmark) -> None:
    http = next(item for item in benchmark.scenarios if item.scenario_id == "http_service")
    assert http.control_ai.true_positive_count >= 1
    assert http.control_ai.false_positive_count >= 1
    assert http.control_ai.not_evaluable_count >= 1
    gateway = next(item for item in benchmark.scenarios if item.scenario_id == GATEWAY_SCENARIO_ID)
    assert gateway.tropic_ai.true_positive_count >= gateway.control_ai.true_positive_count
    assert all(not item.tropic_ids_in_evidence for item in benchmark.scenarios)
    assert all(not item.knowledge_outside_context for item in benchmark.scenarios)
    assert any(row.knowledge_refs for row in gateway.tropic_ai.attributions)


def test_frozen_1_65_1_68_and_gt() -> None:
    assert len(REVIEWED_THREAT_CONCEPTS) == 32
    assert len(TASK_1_66_ITEM_IDS) == 19
    assert tuple(item.id for item in REVIEWED_THREAT_CONCEPTS[:19]) == TASK_1_66_ITEM_IDS
    assert evaluate_tropic_ai_impact().passed is True
    assert evaluate_tropic_ai_grounded_impact().passed is True
    assert evaluate_ground_truth_catalog().passed is True


def test_no_live_llm() -> None:
    from app.evaluation import unified_research_benchmark as module

    lowered = inspect.getsource(module).lower()
    assert "gemini" not in lowered
    assert "httpx" not in lowered
    assert "impact_mock_for" not in inspect.getsource(module.evaluate_unified_research_benchmark)
    assert "impact_grounded_mock_for" in inspect.getsource(module)


def test_prior_evaluations_1_47_to_1_68_still_pass() -> None:
    gateway = evaluate_tropic_retrieval_scenario(GATEWAY_SCENARIO_ID)
    assert gateway.retrieved_record_ids == GATEWAY_CURRENT_RECORD_IDS
    assert evaluate_tropic_retrieval_diagnostics_scenario(GATEWAY_SCENARIO_ID).retrieved_record_ids == GATEWAY_CURRENT_RECORD_IDS
    assert evaluate_tropic_applicability().schema_version == "tropic_applicability_eval_v1"
    assert evaluate_tropic_applicability_v2().schema_version == "tropic_applicability_eval_v2"
    holdout = evaluate_tropic_applicability_holdout()
    actual = tuple((item.scenario_id, item.record_id, item.expected_classification) for item in HOLDOUT_REFERENCES)
    assert actual == (
        ("firmware_update", "software:mal_firmw", "direct"),
        ("firmware_update", "physical:uv_erase", "conditional"),
        ("debug_interfaces", "physical:fi_voltage_instructionskip", "conditional"),
        ("debug_interfaces", "fido:sca_sk_emfi", "not_relevant"),
        ("peripheral_gateway", "software:evict_reload", "not_relevant"),
        ("connected_sensor_gateway", "software:data_extraction", "not_relevant"),
    )
    assert holdout.results[2].actual_classification != "not_relevant"
    assert len(MATRIX_CASES) == 28
    assert evaluate_tropic_applicability_matrix().schema_version == "tropic_applicability_matrix_v1"
    assert evaluate_tropic_ai_context().schema_version == "tropic_ai_context_eval_v1"
    assert evaluate_tropic_ai_mock().passed
    assert evaluate_project_ai_mock().passed
    assert evaluate_tropic_project_ai_integration().passed
    assert evaluate_tropic_ai_impact().passed
    assert evaluate_tropic_ai_grounded_impact().passed
    assert evaluate_ground_truth_catalog().passed
    assert run_end_to_end_benchmark().passed
    for case_id in list_project_eval_cases():
        assert evaluate_project_scenario(case_id).passed
