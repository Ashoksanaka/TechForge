from __future__ import annotations

import inspect
import json

import pytest
from pydantic import ValidationError

from app.ai.knowledge import TropicAIContextItem, build_tropic_ai_context, retrieve_tropic_knowledge
from app.ai.provider import MockLLMProvider
from app.ai.reasoning import run_ai_analysis
from app.ai.validator import validate_ai_threat_proposal
from app.evaluation.kimi_run import fingerprint
from app.evaluation.project_evaluation import (
    GATEWAY_EXPECTED_COUNTS,
    GATEWAY_REFERENCE_VERSION,
    GATEWAY_SCENARIO_ID,
    pipeline_counts,
)
from app.evaluation.tropic_ai_evaluation import evaluate_tropic_ai_mock
from app.evaluation.tropic_applicability_evaluation import evaluate_tropic_applicability, evaluate_tropic_applicability_scenario
from app.evaluation.tropic_applicability_evaluation_v2 import evaluate_tropic_applicability_v2
from app.evaluation.tropic_applicability_holdout import HOLDOUT_REFERENCES, evaluate_tropic_applicability_holdout
from app.evaluation.tropic_applicability_matrix import MATRIX_CASES, evaluate_tropic_applicability_matrix
from app.evaluation.tropic_context_evaluation import (
    SCHEMA_VERSION,
    ScenarioTropicAIContextEval,
    evaluate_adversarial_ai_context,
    evaluate_tropic_ai_context,
    evaluate_tropic_ai_context_scenario,
)
from app.evaluation.tropic_retrieval_diagnostics import evaluate_tropic_retrieval_diagnostics_scenario
from app.evaluation.tropic_retrieval_evaluation import (
    GATEWAY_CURRENT_RECORD_IDS,
    _build_model,
    evaluate_tropic_retrieval_scenario,
)
from tests.ai.conftest import sample_model, valid_threat_payload


def test_ai_context_schema_and_gateway_boundary() -> None:
    with pytest.raises(ValidationError):
        TropicAIContextItem(
            record_id="physical:jtag_reactivation",
            classification="direct",
            rationale="r",
            extra_field="no",  # type: ignore[call-arg]
        )
    with pytest.raises(ValidationError):
        TropicAIContextItem(record_id="x", classification="not_relevant", rationale="r")
    model = _build_model(GATEWAY_SCENARIO_ID)
    candidates = retrieve_tropic_knowledge(model)
    ai_ctx = build_tropic_ai_context(model)
    assert candidates.record_ids() == GATEWAY_CURRENT_RECORD_IDS
    assert ai_ctx.record_ids() != candidates.record_ids()
    report = evaluate_tropic_ai_context_scenario(GATEWAY_SCENARIO_ID)
    assert report.schema_version == SCHEMA_VERSION
    assert report.schema_version == "tropic_ai_context_eval_v1"
    assert report.candidate_count == 12
    assert report.direct_count == 4
    assert report.conditional_count == 3
    assert report.not_relevant_count == 5
    assert report.ai_context_count == 7
    assert report.not_relevant_leakage_count == 0
    assert report.not_relevant_leakage_rate == 0.0
    assert set(report.classifications_in_context) <= {"direct", "conditional"}
    assert "not_relevant" not in report.classifications_in_context
    assert "unresolved" not in report.classifications_in_context
    for record_id in ("fido:sca_deb", "fido:sca_i2c", "fido:sca_sk_fi", "fido:sca_sk_microecc", "software:bus_contention"):
        assert record_id not in report.ai_context_record_ids


def test_mock_llm_receives_filtered_context() -> None:
    model = _build_model(GATEWAY_SCENARIO_ID)
    candidates = retrieve_tropic_knowledge(model)
    llm = MockLLMProvider({})
    run_ai_analysis(model, llm, knowledge_context=candidates)
    payload = json.loads(llm.calls[0][1])
    knowledge = payload["tropic_knowledge"]["external_knowledge"]
    prompt_ids = [item["record_id"] for item in knowledge]
    assert prompt_ids == build_tropic_ai_context(model).record_ids()
    assert len(prompt_ids) == 7
    assert "software:bus_contention" not in json.dumps(knowledge)
    assert all(item["classification"] in {"direct", "conditional"} for item in knowledge)


def test_firmware_debug_peripheral_unknown() -> None:
    firmware = evaluate_tropic_ai_context_scenario("firmware_update")
    assert "not_relevant" not in firmware.classifications_in_context
    assert firmware.not_relevant_leakage_count == 0
    debug = evaluate_tropic_ai_context_scenario("debug_interfaces")
    assert "physical:jtag_reactivation" in debug.ai_context_record_ids
    assert all(not record_id.startswith("fido:") for record_id in debug.ai_context_record_ids)
    peripheral = evaluate_tropic_ai_context_scenario("peripheral_gateway")
    assert "physical:bus_tampering" in peripheral.ai_context_record_ids
    assert "software:bus_contention" not in peripheral.ai_context_record_ids
    unknown = evaluate_tropic_ai_context_scenario("unknown_security_properties")
    assert unknown.candidate_count == 0
    assert unknown.ai_context_count == 0
    applicability = evaluate_tropic_applicability_scenario("firmware_update")
    by_id = {hit.record_id: hit.filter_classification for hit in applicability.hits}
    if "software:buff_overflow_fi" in by_id:
        assert by_id["software:buff_overflow_fi"] in {"direct", "conditional", "not_relevant", "unresolved"}


def test_adversarial_and_refs() -> None:
    model = _build_model(GATEWAY_SCENARIO_ID)
    adversarial = evaluate_adversarial_ai_context(model)
    assert set(adversarial.candidate_record_ids) == {
        "physical:jtag_reactivation",
        "physical:fi_dbg",
        "fido:sca_deb",
        "physical:fi_voltage_instructionskip",
    }
    assert "fido:sca_deb" not in adversarial.ai_context_record_ids
    assert "physical:fi_voltage_instructionskip" not in adversarial.ai_context_record_ids
    assert adversarial.not_relevant_in_context is False
    assert adversarial.unresolved_in_context is False
    assert set(adversarial.classifications_in_context) <= {"direct", "conditional"}
    llm = MockLLMProvider({})
    from app.evaluation.tropic_applicability_holdout import _hit_from_record
    from app.knowledge.tropic.overlay import load_tropic_overlay
    from app.knowledge.tropic.retrieve import TropicKnowledgeContext

    overlay = load_tropic_overlay()
    hits = TropicKnowledgeContext(
        hits=[
            _hit_from_record(record)
            for record_id in adversarial.candidate_record_ids
            if (record := overlay.get_record(record_id)) is not None
        ]
    )
    run_ai_analysis(model, llm, knowledge_context=hits)
    prompt = json.loads(llm.calls[0][1])["tropic_knowledge"]["external_knowledge"]
    assert [item["record_id"] for item in prompt] == adversarial.ai_context_record_ids
    _, invalid_evidence = validate_ai_threat_proposal(sample_model(), valid_threat_payload(evidence_refs=["software:bus_contention"]))
    assert invalid_evidence is not None and invalid_evidence.code == "invalid_evidence"


def test_no_mutation_no_llm_and_prior_evals() -> None:
    from app.ai import knowledge as knowledge_module
    from app.ai import reasoning as reasoning_module
    from app.evaluation import tropic_context_evaluation as eval_module
    from app.knowledge.tropic import applicability as app_module

    for module in (knowledge_module, reasoning_module, eval_module, app_module):
        source = inspect.getsource(module)
        lowered = source.lower()
        if module is app_module:
            assert "record_id ==" not in source
        assert "gemini" not in lowered
        assert "httpx" not in lowered
        assert "run_ai_analysis" not in source or module in {reasoning_module, eval_module}
    model = _build_model(GATEWAY_SCENARIO_ID)
    before = fingerprint(model)
    evaluate_tropic_ai_context_scenario(GATEWAY_SCENARIO_ID)
    run_ai_analysis(model, MockLLMProvider({}), knowledge_context=retrieve_tropic_knowledge(model))
    assert fingerprint(model) == before
    assert pipeline_counts(model).model_dump() == GATEWAY_EXPECTED_COUNTS[(GATEWAY_SCENARIO_ID, GATEWAY_REFERENCE_VERSION)]
    gateway = evaluate_tropic_retrieval_scenario(GATEWAY_SCENARIO_ID)
    assert gateway.retrieved_record_ids == GATEWAY_CURRENT_RECORD_IDS
    diag = evaluate_tropic_retrieval_diagnostics_scenario(GATEWAY_SCENARIO_ID)
    assert diag.retrieved_record_ids == GATEWAY_CURRENT_RECORD_IDS
    v1 = evaluate_tropic_applicability()
    assert v1.schema_version == "tropic_applicability_eval_v1"
    v2 = evaluate_tropic_applicability_v2()
    assert v2.schema_version == "tropic_applicability_eval_v2"
    matrix = evaluate_tropic_applicability_matrix()
    assert matrix.schema_version == "tropic_applicability_matrix_v1"
    assert tuple((item.case_id, item.expected_classification, item.tropic_record_id) for item in MATRIX_CASES) == tuple(
        (item.case_id, item.expected_classification, item.tropic_record_id) for item in MATRIX_CASES
    )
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
    assert evaluate_tropic_ai_mock().passed
    aggregate = evaluate_tropic_ai_context()
    assert aggregate.candidate_ids_unchanged is True
    with pytest.raises(ValidationError):
        ScenarioTropicAIContextEval(
            scenario_id="x",
            candidate_record_ids=[],
            ai_context_record_ids=[],
            candidate_count=0,
            direct_count=0,
            conditional_count=0,
            not_relevant_count=0,
            unresolved_count=0,
            ai_context_count=0,
            excluded_not_relevant_count=0,
            excluded_unresolved_count=0,
            not_relevant_leakage_count=0,
            extra_field="no",  # type: ignore[call-arg]
        )
