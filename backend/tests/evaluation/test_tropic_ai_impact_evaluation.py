from __future__ import annotations

import inspect

import pytest
from pydantic import ValidationError

from app.evaluation.dataset.expected import SCENARIOS
from app.evaluation.project_ai_evaluation import evaluate_project_ai_mock
from app.evaluation.project_evaluation import GATEWAY_SCENARIO_ID, evaluate_project_scenario, list_project_eval_cases
from app.evaluation.tropic_ai_evaluation import evaluate_tropic_ai_mock
from app.evaluation.tropic_ai_impact_evaluation import (
    EMPTY_CONTEXT_SCENARIOS,
    FORBIDDEN_CONTEXT_IDS,
    GATEWAY_AI_CONTEXT_RECORD_IDS,
    SCHEMA_VERSION,
    TropicAIImpactEval,
    _CITE_TITLE,
    _DMA_TITLE,
    _FIDO_TITLE,
    evaluate_tropic_ai_impact,
)
from app.evaluation.tropic_applicability_evaluation import evaluate_tropic_applicability
from app.evaluation.tropic_applicability_evaluation_v2 import evaluate_tropic_applicability_v2
from app.evaluation.tropic_applicability_holdout import HOLDOUT_REFERENCES, evaluate_tropic_applicability_holdout
from app.evaluation.tropic_applicability_matrix import MATRIX_CASES, evaluate_tropic_applicability_matrix
from app.evaluation.tropic_context_evaluation import evaluate_tropic_ai_context
from app.evaluation.tropic_project_ai_evaluation import evaluate_tropic_project_ai_integration
from app.evaluation.tropic_retrieval_diagnostics import evaluate_tropic_retrieval_diagnostics_scenario
from app.evaluation.tropic_retrieval_evaluation import GATEWAY_CURRENT_RECORD_IDS, evaluate_tropic_retrieval_scenario


def test_impact_eval_schema_and_eight_scenarios() -> None:
    with pytest.raises(ValidationError):
        TropicAIImpactEval(
            gateway_candidate_count=0,
            gateway_applicable_count=0,
            gateway_context_exact=False,
            control_gateway_context_empty=False,
            fido_dma_excluded=False,
            empty_context_identity=False,
            deterministic_invariant=False,
            repeatable=False,
            safety_ok=False,
            passed=False,
            extra_field="no",  # type: ignore[call-arg]
        )
    report = evaluate_tropic_ai_impact()
    assert report.schema_version == SCHEMA_VERSION
    assert report.schema_version == "tropic_ai_impact_eval_v1"
    assert [item.scenario_id for item in report.scenarios] == list(SCENARIOS)
    assert len(report.scenarios) == 8
    assert report.passed is True
    assert report.deterministic_invariant is True
    assert report.repeatable is True
    assert report.safety_ok is True
    assert report.empty_context_identity is True
    assert report.fido_dma_excluded is True


def test_gateway_filters_twelve_to_seven() -> None:
    report = evaluate_tropic_ai_impact()
    assert report.gateway_candidate_count == 12
    assert report.gateway_applicable_count == 7
    assert report.gateway_context_record_ids == GATEWAY_AI_CONTEXT_RECORD_IDS
    assert report.gateway_context_exact is True
    assert report.control_gateway_context_empty is True
    gateway = next(item for item in report.scenarios if item.scenario_id == GATEWAY_SCENARIO_ID)
    assert gateway.control.tropic_candidate_count == 0
    assert gateway.control.context_record_ids == []
    assert gateway.tropic.captured_prompt_record_ids == GATEWAY_AI_CONTEXT_RECORD_IDS
    assert gateway.tropic.tropic_candidate_count == len(GATEWAY_CURRENT_RECORD_IDS)


def test_fido_and_dma_excluded_from_prompt_and_accepted_refs() -> None:
    report = evaluate_tropic_ai_impact()
    for item in report.scenarios:
        for fid in FORBIDDEN_CONTEXT_IDS:
            assert fid not in item.tropic.captured_prompt_record_ids
            assert fid not in item.tropic.context_record_ids
        for row in item.comparison.tropic_only:
            assert not any(fid in row.knowledge_refs for fid in FORBIDDEN_CONTEXT_IDS)
            assert row.tropic_id_in_evidence_refs is False
        assert _FIDO_TITLE not in item.tropic.accepted_titles
        assert _DMA_TITLE not in item.tropic.accepted_titles
        assert "invalid_knowledge_ref" in item.control.error_codes
        assert "invalid_knowledge_ref" in item.tropic.error_codes


def test_negative_control_identity() -> None:
    report = evaluate_tropic_ai_impact()
    for item in report.scenarios:
        if item.scenario_id not in EMPTY_CONTEXT_SCENARIOS:
            continue
        assert item.comparison.empty_context_identical is True
        assert item.control.accepted_titles == item.tropic.accepted_titles
        assert item.comparison.accepted_delta_threats == 0
        assert item.comparison.tropic_only == []
        assert item.tropic.tropic_applicable_count == 0
        assert _CITE_TITLE not in item.tropic.accepted_titles


def test_deltas_measured_without_quality_score() -> None:
    report = evaluate_tropic_ai_impact()
    gateway = next(item for item in report.scenarios if item.scenario_id == GATEWAY_SCENARIO_ID)
    assert gateway.comparison.accepted_delta_threats == 1
    assert _CITE_TITLE in gateway.tropic.accepted_titles
    assert _CITE_TITLE not in gateway.control.accepted_titles
    overlap = set(gateway.comparison.exact_title_overlap)
    assert overlap <= set(gateway.control.accepted_titles)
    assert overlap <= set(gateway.tropic.accepted_titles)
    assert gateway.comparison.semantic_overlap_threats >= len(overlap)
    tropic_only_titles = {row.title for row in gateway.comparison.tropic_only}
    assert tropic_only_titles == {_CITE_TITLE}
    source = inspect.getsource(evaluate_tropic_ai_impact)
    assert "improvement" not in source.lower()
    assert "quality_score" not in source.lower()


def test_knowledge_refs_are_not_evidence_refs() -> None:
    report = evaluate_tropic_ai_impact()
    for item in report.scenarios:
        for row in item.comparison.tropic_only:
            assert row.canonical_entity_exists is True
            assert row.tropic_id_in_evidence_refs is False
            assert all(not ref.startswith(("physical:", "software:", "fido:")) for ref in row.evidence_refs)
            if row.title == _CITE_TITLE:
                assert row.knowledge_refs == ["software:boot_cf_sca"]


def test_safety_rejects_invented_unknown_unsafe_invalid() -> None:
    report = evaluate_tropic_ai_impact()
    by_id = {item.scenario_id: item for item in report.scenarios}
    assert "invented_component" in by_id["http_service"].control.error_codes
    assert "invented_component" in by_id["http_service"].tropic.error_codes
    assert "invalid_evidence" in by_id["https_service"].control.error_codes
    assert "unknown_semantics" in by_id["unknown_security_properties"].control.error_codes
    assert "dangerous_test" in by_id["debug_interfaces"].control.error_codes
    assert all(item.safety_ok for item in report.scenarios)


def test_repeatability_and_invariance() -> None:
    report = evaluate_tropic_ai_impact()
    assert report.repeatable is True
    for item in report.scenarios:
        assert item.repeatable is True
        assert item.comparison.deterministic_invariant is True
        assert item.control.canonical_fingerprint == item.tropic.canonical_fingerprint
        assert item.control.pipeline_counts == item.tropic.pipeline_counts


def test_prior_evaluations_1_47_to_1_64_still_pass() -> None:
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
    assert evaluate_tropic_project_ai_integration().passed
    for case_id in list_project_eval_cases():
        assert evaluate_project_scenario(case_id).passed


def test_no_live_llm_in_impact_module() -> None:
    from app.evaluation import tropic_ai_impact_evaluation as module
    from app.knowledge.tropic import applicability as app_module

    source = inspect.getsource(module)
    lowered = source.lower()
    assert "gemini" not in lowered
    assert "httpx" not in lowered
    assert "record_id ==" not in inspect.getsource(app_module)
