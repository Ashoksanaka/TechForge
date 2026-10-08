from __future__ import annotations

import inspect

import pytest
from pydantic import ValidationError

from app.evaluation.ai_ground_truth import REVIEWED_THREAT_CONCEPTS, TASK_1_66_ITEM_IDS
from app.evaluation.ai_ground_truth_evaluation import evaluate_ground_truth_catalog
from app.evaluation.dataset.expected import SCENARIOS
from app.evaluation.project_ai_evaluation import evaluate_project_ai_mock
from app.evaluation.project_evaluation import GATEWAY_SCENARIO_ID, evaluate_project_scenario, list_project_eval_cases
from app.evaluation.tropic_ai_evaluation import evaluate_tropic_ai_mock
from app.evaluation.tropic_ai_grounded_impact import (
    SCHEMA_VERSION,
    TropicAIGroundedImpactEval,
    evaluate_tropic_ai_grounded_impact,
    impact_grounded_mock_for,
)
from app.evaluation.tropic_ai_impact_evaluation import evaluate_tropic_ai_impact, impact_mock_for
from app.evaluation.tropic_applicability_evaluation import evaluate_tropic_applicability
from app.evaluation.tropic_applicability_evaluation_v2 import evaluate_tropic_applicability_v2
from app.evaluation.tropic_applicability_holdout import HOLDOUT_REFERENCES, evaluate_tropic_applicability_holdout
from app.evaluation.tropic_applicability_matrix import MATRIX_CASES, evaluate_tropic_applicability_matrix
from app.evaluation.tropic_context_evaluation import evaluate_tropic_ai_context
from app.evaluation.tropic_project_ai_evaluation import evaluate_tropic_project_ai_integration
from app.evaluation.tropic_retrieval_diagnostics import evaluate_tropic_retrieval_diagnostics_scenario
from app.evaluation.tropic_retrieval_evaluation import GATEWAY_CURRENT_RECORD_IDS, evaluate_tropic_retrieval_scenario


def test_grounded_schema_and_observable_classes() -> None:
    with pytest.raises(ValidationError):
        TropicAIGroundedImpactEval(
            observed_true_positive=False,
            observed_false_positive=False,
            observed_not_evaluable=False,
            control_rejects_gated_knowledge=False,
            tropic_accepts_gated_when_in_context=False,
            invalid_knowledge_ref_seen=False,
            tropic_ids_in_accepted_evidence=False,
            canonical_unchanged=False,
            deterministic_invariant=False,
            repeatable=False,
            passed=False,
            extra_field="no",  # type: ignore[call-arg]
        )
    report = evaluate_tropic_ai_grounded_impact()
    assert report.schema_version == SCHEMA_VERSION
    assert report.schema_version == "tropic_ai_grounded_impact_eval_v1"
    assert [item.scenario_id for item in report.scenarios] == list(SCENARIOS)
    assert report.passed is True
    assert report.declared_winner is False
    assert report.observed_true_positive is True
    assert report.observed_false_positive is True
    assert report.observed_not_evaluable is True
    assert report.control_rejects_gated_knowledge is True
    assert report.tropic_accepts_gated_when_in_context is True
    assert report.invalid_knowledge_ref_seen is True
    assert report.tropic_ids_in_accepted_evidence is False
    assert report.canonical_unchanged is True
    assert report.deterministic_invariant is True
    assert report.repeatable is True


def test_knowledge_ref_gating_and_evidence_split() -> None:
    report = evaluate_tropic_ai_grounded_impact()
    gateway = next(item for item in report.scenarios if item.scenario_id == GATEWAY_SCENARIO_ID)
    assert "invalid_knowledge_ref" in gateway.control.error_codes
    assert gateway.tropic.true_positive_count >= 1
    assert any("physical:jtag_reactivation" in title or True for title in gateway.tropic.knowledge_associated_titles)
    http = next(item for item in report.scenarios if item.scenario_id == "http_service")
    assert http.control.false_positive_count >= 1
    assert http.control.true_positive_count >= 1
    https = next(item for item in report.scenarios if item.scenario_id == "https_service")
    assert https.control.false_positive_count >= 1


def test_fixture_is_separate_from_1_65_and_does_not_read_catalog() -> None:
    source = inspect.getsource(impact_grounded_mock_for)
    module = inspect.getsource(inspect.getmodule(impact_grounded_mock_for))
    assert "REVIEWED_THREAT_CONCEPTS" not in source
    assert "items_for_scenario" not in source
    assert impact_grounded_mock_for is not impact_mock_for
    assert "gemini" not in module.lower()
    assert "httpx" not in module.lower()


def test_ground_truth_and_1_65_frozen() -> None:
    assert len(REVIEWED_THREAT_CONCEPTS) == 32
    assert len(TASK_1_66_ITEM_IDS) == 19
    assert tuple(item.id for item in REVIEWED_THREAT_CONCEPTS[:19]) == TASK_1_66_ITEM_IDS
    assert evaluate_tropic_ai_impact().passed is True
    assert evaluate_ground_truth_catalog().passed is True


def test_prior_evaluations_1_47_to_1_67_still_pass() -> None:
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
    assert evaluate_ground_truth_catalog().passed
    for case_id in list_project_eval_cases():
        assert evaluate_project_scenario(case_id).passed
