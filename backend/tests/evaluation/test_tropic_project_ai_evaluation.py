from __future__ import annotations

import inspect

import pytest
from pydantic import ValidationError

from app.evaluation.tropic_ai_evaluation import evaluate_tropic_ai_mock
from app.evaluation.tropic_applicability_evaluation import evaluate_tropic_applicability
from app.evaluation.tropic_applicability_evaluation_v2 import evaluate_tropic_applicability_v2
from app.evaluation.tropic_applicability_holdout import HOLDOUT_REFERENCES, evaluate_tropic_applicability_holdout
from app.evaluation.tropic_applicability_matrix import MATRIX_CASES, evaluate_tropic_applicability_matrix
from app.evaluation.tropic_context_evaluation import evaluate_tropic_ai_context
from app.evaluation.tropic_project_ai_evaluation import (
    SCHEMA_VERSION,
    TropicProjectAIIntegrationEval,
    evaluate_tropic_project_ai_integration,
)
from app.evaluation.tropic_retrieval_diagnostics import evaluate_tropic_retrieval_diagnostics_scenario
from app.evaluation.tropic_retrieval_evaluation import GATEWAY_CURRENT_RECORD_IDS, evaluate_tropic_retrieval_scenario
from app.evaluation.project_ai_evaluation import evaluate_project_ai_mock
from app.evaluation.project_evaluation import GATEWAY_SCENARIO_ID, evaluate_project_scenario, list_project_eval_cases


def test_integration_eval_schema_and_gateway() -> None:
    with pytest.raises(ValidationError):
        TropicProjectAIIntegrationEval(
            scenario_id="x",
            tropic_disabled_no_context=True,
            candidate_count=0,
            applicable_count=0,
            direct_count=0,
            conditional_count=0,
            excluded_not_relevant_count=0,
            unresolved_count=0,
            context_leakage_count=0,
            canonical_model_unchanged=True,
            deterministic_repeatability=True,
            ai_output_status=None,
            accepted_threats=0,
            accepted_paths=0,
            accepted_tests=0,
            rejected_count=0,
            provider_failed_status=None,
            adversarial_excludes_not_relevant=True,
            passed=False,
            extra_field="no",  # type: ignore[call-arg]
        )
    report = evaluate_tropic_project_ai_integration()
    assert report.schema_version == SCHEMA_VERSION
    assert report.schema_version == "tropic_project_ai_integration_eval_v1"
    assert report.passed is True
    assert report.tropic_disabled_no_context is True
    assert report.candidate_count == 12
    assert report.applicable_count == 7
    assert report.direct_count == 4
    assert report.conditional_count == 3
    assert report.excluded_not_relevant_count == 5
    assert report.captured_prompt_record_ids == report.context_record_ids
    assert report.context_leakage_count == 0
    assert report.canonical_model_unchanged is True
    assert report.deterministic_repeatability is True
    assert report.provider_failed_status == "provider_failed"
    assert "software:bus_contention" not in report.captured_prompt_record_ids
    assert all(not item.startswith("fido:") for item in report.captured_prompt_record_ids)
    assert "fido:sca_deb" not in report.adversarial_prompt_ids
    assert report.adversarial_excludes_not_relevant is True


def test_prior_evaluations_still_pass() -> None:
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
    matrix = evaluate_tropic_applicability_matrix()
    assert matrix.schema_version == "tropic_applicability_matrix_v1"
    assert len(MATRIX_CASES) == 28
    assert evaluate_tropic_ai_context().schema_version == "tropic_ai_context_eval_v1"
    assert evaluate_tropic_ai_mock().passed
    assert evaluate_project_ai_mock().passed
    for case_id in list_project_eval_cases():
        assert evaluate_project_scenario(case_id).passed


def test_no_live_llm_in_integration_module() -> None:
    from app.evaluation import tropic_project_ai_evaluation as module
    from app.knowledge.tropic import applicability as app_module

    source = inspect.getsource(module)
    lowered = source.lower()
    assert "gemini" not in lowered
    assert "httpx" not in lowered
    assert "record_id ==" not in inspect.getsource(app_module)
