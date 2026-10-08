from __future__ import annotations

import hashlib
import inspect
from pathlib import Path

import pytest
from pydantic import ValidationError

from app.ai.knowledge import retrieve_tropic_knowledge
from app.evaluation.kimi_run import fingerprint
from app.evaluation.metrics import quality_rate
from app.evaluation.project_evaluation import (
    GATEWAY_EXPECTED_COUNTS,
    GATEWAY_REFERENCE_VERSION,
    GATEWAY_SCENARIO_ID,
    pipeline_counts,
)
from app.evaluation.tropic_retrieval_diagnostics import (
    SCHEMA_VERSION,
    RetrievalDiagnostic,
    diagnostic_record_ids_match_retrieval,
    evaluate_tropic_retrieval_diagnostics,
    evaluate_tropic_retrieval_diagnostics_scenario,
)
from app.evaluation.tropic_retrieval_evaluation import (
    GATEWAY_CURRENT_RECORD_IDS,
    _build_model,
    evaluate_tropic_retrieval_scenario,
)
from app.evaluation.tropic_retrieval_references import REVIEWED_TROPIC_REFERENCES

_BACKEND = Path(__file__).resolve().parents[2]
_RETRIEVE_SHA256 = "be497d93b92f4154c051d500d3ee2cacb0d55714c88a533cd5898305f772c900"
_DICTIONARIES_SHA256 = "ee45faa7b36704ae536e7fc95d909a9f89ab678639d183b7ce9c855939cd59df"


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_retriever_files_unchanged_for_task_1_57() -> None:
    assert _sha256(_BACKEND / "app" / "knowledge" / "tropic" / "retrieve.py") == _RETRIEVE_SHA256
    assert _sha256(_BACKEND / "app" / "knowledge" / "tropic" / "dictionaries.py") == _DICTIONARIES_SHA256


def test_diagnostic_schema_forbids_extra_and_is_versioned() -> None:
    report = evaluate_tropic_retrieval_diagnostics()
    assert report.schema_version == SCHEMA_VERSION
    assert report.schema_version == "tropic_retrieval_diag_v1"
    with pytest.raises(ValidationError):
        RetrievalDiagnostic(
            scenario_id="connected_sensor_gateway",
            record_id="physical:jtag_reactivation",
            retrieval_rank=1,
            retrieval_reason=["matched_emb3d_pid"],
            matching_mechanisms=["pid_match"],
            v2_relevance="direct",
            diagnostic_category="direct_concept",
            review_rationale="x",
            extra_field="no",  # type: ignore[call-arg]
        )


def test_gateway_remains_exactly_twelve_records() -> None:
    result = evaluate_tropic_retrieval_diagnostics_scenario(GATEWAY_SCENARIO_ID)
    assert result.retrieved_record_ids == GATEWAY_CURRENT_RECORD_IDS
    assert result.retrieved_records == 12
    assert len(result.hits) == 12
    assert evaluate_tropic_retrieval_scenario(GATEWAY_SCENARIO_ID).retrieved_record_ids == GATEWAY_CURRENT_RECORD_IDS


def test_diagnostic_does_not_change_retrieved_ids_or_reasons() -> None:
    model = _build_model(GATEWAY_SCENARIO_ID)
    retrieved = retrieve_tropic_knowledge(model)
    diagnosed = evaluate_tropic_retrieval_diagnostics_scenario(GATEWAY_SCENARIO_ID)
    assert diagnosed.retrieved_record_ids == retrieved.record_ids()
    assert [hit.retrieval_reason for hit in diagnosed.hits] == [list(hit.reasons) for hit in retrieved.hits]
    assert diagnostic_record_ids_match_retrieval(GATEWAY_SCENARIO_ID, model)
    for scenario_id in (
        "firmware_update",
        "debug_interfaces",
        "peripheral_gateway",
        "http_service",
        "https_service",
        "unknown_security_properties",
    ):
        assert diagnostic_record_ids_match_retrieval(scenario_id)


def test_all_twelve_gateway_records_have_deterministic_diagnostics() -> None:
    first = evaluate_tropic_retrieval_diagnostics_scenario(GATEWAY_SCENARIO_ID)
    second = evaluate_tropic_retrieval_diagnostics_scenario(GATEWAY_SCENARIO_ID)
    assert [hit.record_id for hit in first.hits] == GATEWAY_CURRENT_RECORD_IDS
    for hit in first.hits:
        assert hit.retrieval_rank >= 1
        assert hit.retrieval_reason
        assert hit.matching_mechanisms
        assert hit.v2_relevance in {"direct", "conditional", "not_relevant", "not_reviewed"}
        assert hit.review_rationale
        assert "tid_match" not in hit.matching_mechanisms
        assert "incidental_record_text_match" not in hit.matching_mechanisms
        assert "special_embedded_interface_match" not in hit.matching_mechanisms
        assert hit.matched_tid_ids == []
    assert [hit.matching_mechanisms for hit in first.hits] == [hit.matching_mechanisms for hit in second.hits]
    assert [hit.diagnostic_category for hit in first.hits] == [hit.diagnostic_category for hit in second.hits]


def test_fido_records_have_evidence_backed_classifications() -> None:
    gateway = evaluate_tropic_retrieval_diagnostics_scenario(GATEWAY_SCENARIO_ID)
    fido = [hit for hit in gateway.hits if hit.record_id.startswith("fido:")]
    assert fido
    assert gateway.fido.retrieved == len(fido)
    assert gateway.fido.direct == 0
    assert gateway.fido.not_relevant == len(fido)
    for hit in fido:
        assert hit.v2_relevance == "not_relevant"
        assert hit.retrieval_reason
        assert hit.matching_mechanisms
        assert hit.matched_surface_terms or hit.matched_pid_ids or hit.matched_vector_terms
        assert hit.diagnostic_category == "fido_product_contamination"


def test_dma_leakage_is_diagnosed_and_is_not_architecture_evidence() -> None:
    gateway = evaluate_tropic_retrieval_diagnostics_scenario(GATEWAY_SCENARIO_ID)
    peripheral = evaluate_tropic_retrieval_diagnostics_scenario("peripheral_gateway")
    assert gateway.dma_in_architecture_query is False
    assert peripheral.dma_in_architecture_query is False
    for result in (gateway, peripheral):
        hit = next(item for item in result.hits if item.record_id == "software:bus_contention")
        assert hit.dma_in_record_attack_text is True
        assert hit.dma_in_architecture_query is False
        assert hit.diagnostic_category == "narrative_dma_not_query"
        assert "pid_match" in hit.matching_mechanisms or "surface_label_match" in hit.matching_mechanisms
        assert "incidental_record_text_match" not in hit.matching_mechanisms
        assert "PID-13" in hit.matched_pid_ids or any("bus" in term for term in hit.matched_surface_terms)


def test_firmware_debug_and_peripheral_non_direct_records_are_explained() -> None:
    firmware = evaluate_tropic_retrieval_diagnostics_scenario("firmware_update")
    non_direct = [hit for hit in firmware.hits if hit.v2_relevance != "direct"]
    assert non_direct
    assert all(hit.retrieval_reason and hit.matching_mechanisms for hit in non_direct)
    assert any(hit.diagnostic_category == "firmware_debug_cross_contamination" for hit in firmware.hits)
    debug = evaluate_tropic_retrieval_diagnostics_scenario("debug_interfaces")
    debug_non_direct = [hit for hit in debug.hits if hit.v2_relevance != "direct"]
    assert len(debug_non_direct) == 7
    assert all(hit.retrieval_reason for hit in debug_non_direct)
    pid_or_surface = {
        "pid_match",
        "surface_label_match",
        "vector_label_match",
        "alias_match",
    }
    assert all(set(hit.matching_mechanisms) & pid_or_surface for hit in debug_non_direct)
    peripheral = evaluate_tropic_retrieval_diagnostics_scenario("peripheral_gateway")
    assert {hit.record_id for hit in peripheral.hits} == {
        "fido:sca_i2c",
        "physical:bus_tampering",
        "software:bus_contention",
    }
    i2c = next(hit for hit in peripheral.hits if hit.record_id == "fido:sca_i2c")
    assert i2c.v2_relevance == "not_relevant"
    assert i2c.retrieval_reason


def test_multiple_matching_mechanisms_can_coexist_and_are_not_record_counts() -> None:
    report = evaluate_tropic_retrieval_diagnostics()
    multi = [
        hit
        for row in report.scenarios
        for hit in row.hits
        if len(hit.matching_mechanisms) > 1
    ]
    assert multi
    mechanism_total = sum(report.mechanism_occurrence_counts.values())
    assert mechanism_total != report.total_retrieved_hits
    assert report.mechanism_occurrence_counts
    unknown = next(row for row in report.scenarios if row.scenario_id == "unknown_security_properties")
    http = next(row for row in report.scenarios if row.scenario_id == "http_service")
    assert unknown.retrieved_records == 0
    assert http.retrieved_records == 0
    assert quality_rate(0, 0) is None


def test_top_12_cap_is_not_speculatively_reconstructed() -> None:
    report = evaluate_tropic_retrieval_diagnostics()
    assert report.cap_effect_unobservable is True
    for row in report.scenarios:
        assert row.cap_effect_unobservable is True
        assert row.excluded_record_ids == []


def test_no_llm_and_no_canonical_model_mutation() -> None:
    from app.evaluation import tropic_retrieval_diagnostics as diag_module

    source = inspect.getsource(diag_module)
    lowered = source.lower()
    assert "nvidia" not in lowered
    assert "gemini" not in lowered
    assert "run_ai_analysis" not in source
    assert "MockLLMProvider" not in source
    assert "httpx" not in lowered
    model = _build_model(GATEWAY_SCENARIO_ID)
    before = fingerprint(model)
    evaluate_tropic_retrieval_diagnostics_scenario(GATEWAY_SCENARIO_ID)
    retrieve_tropic_knowledge(model)
    assert fingerprint(model) == before
    counts = pipeline_counts(model).model_dump()
    assert counts == GATEWAY_EXPECTED_COUNTS[(GATEWAY_SCENARIO_ID, GATEWAY_REFERENCE_VERSION)]


def test_task_1_55_and_1_56_labels_unchanged() -> None:
    result = evaluate_tropic_retrieval_scenario(GATEWAY_SCENARIO_ID)
    assert result.pid_recall == 1.0
    assert result.tid_recall is None
    assert result.schema_version == "tropic_retrieval_eval_v1"
    assert result.concept_eval.schema_version == "tropic_retrieval_eval_v2"
    assert result.concept_eval.direct_precision == quality_rate(4, 12)
    assert {row.expected_record_ids[0] for row in REVIEWED_TROPIC_REFERENCES if row.scenario_id == GATEWAY_SCENARIO_ID}
    diagnosed = evaluate_tropic_retrieval_diagnostics_scenario(GATEWAY_SCENARIO_ID)
    v2 = {hit.record_id: hit.relevance for hit in result.concept_eval.hits}
    for hit in diagnosed.hits:
        assert hit.v2_relevance == v2[hit.record_id]


def test_http_unknown_metrics_are_none_when_empty() -> None:
    report = evaluate_tropic_retrieval_diagnostics()
    assert report.repeatable is True
    assert report.scenarios_evaluated == 8
    https = next(row for row in report.scenarios if row.scenario_id == "https_service")
    assert https.retrieved_records == 0
    assert https.direct_hits == 0
    privileged = next(row for row in report.scenarios if row.scenario_id == "privileged_service")
    assert privileged.retrieved_records == 0
