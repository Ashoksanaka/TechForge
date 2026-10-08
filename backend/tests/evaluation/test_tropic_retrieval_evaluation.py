from __future__ import annotations

import inspect

from app.ai.knowledge import retrieve_tropic_knowledge
from app.evaluation import tropic_retrieval_evaluation as eval_module
from app.evaluation.dataset.expected import SCENARIOS
from app.evaluation.end_to_end import SCENARIO_IDS, run_end_to_end_benchmark
from app.evaluation.kimi_run import fingerprint
from app.evaluation.metrics import quality_rate
from app.evaluation.project_ai_evaluation import evaluate_project_ai_mock
from app.evaluation.project_evaluation import (
    GATEWAY_EXPECTED_COUNTS,
    GATEWAY_REFERENCE_VERSION,
    GATEWAY_SCENARIO_ID,
    evaluate_project_scenario,
    list_project_eval_cases,
    pipeline_counts,
)
from app.evaluation.tropic_ai_evaluation import evaluate_tropic_ai_mock
from app.evaluation.tropic_retrieval_evaluation import (
    GATEWAY_CURRENT_RECORD_IDS,
    SCHEMA_VERSION,
    ReviewedReference,
    _build_model,
    _classify_hit,
    evaluate_tropic_retrieval,
    evaluate_tropic_retrieval_scenario,
    reviewed_reference,
)
from app.knowledge.tropic.retrieve import TropicKnowledgeHit, TropicProvenance


def test_all_eight_dataset_scenarios_evaluated_once() -> None:
    report = evaluate_tropic_retrieval()
    ids = [row.scenario_id for row in report.scenarios]
    assert ids == list(SCENARIOS)
    assert tuple(ids) == SCENARIO_IDS
    assert len(ids) == 8
    assert len(set(ids)) == 8
    assert report.scenarios_evaluated == 8
    assert report.schema_version == SCHEMA_VERSION


def test_retrieval_is_deterministic() -> None:
    first = evaluate_tropic_retrieval_scenario(GATEWAY_SCENARIO_ID)
    second = evaluate_tropic_retrieval_scenario(GATEWAY_SCENARIO_ID)
    assert first.retrieved_record_ids == second.retrieved_record_ids
    assert first.retrieved_pids == second.retrieved_pids
    assert first.retrieved_tids == second.retrieved_tids
    assert [hit.reasons for hit in first.hits] == [hit.reasons for hit in second.hits]
    assert first.repeatable is True


def test_gateway_retrieves_current_twelve_record_set() -> None:
    result = evaluate_tropic_retrieval_scenario(GATEWAY_SCENARIO_ID)
    assert result.retrieved_record_ids == GATEWAY_CURRENT_RECORD_IDS
    assert result.retrieved_records == 12
    assert result.cap_respected is True
    assert result.schema_version == SCHEMA_VERSION
    assert result.concept_eval.schema_version == "tropic_retrieval_eval_v2"


def test_pid_tid_extraction_is_deterministic() -> None:
    model = _build_model(GATEWAY_SCENARIO_ID)
    first = retrieve_tropic_knowledge(model)
    second = retrieve_tropic_knowledge(model)
    assert first.pids() == second.pids()
    assert first.tids() == second.tids()
    result = evaluate_tropic_retrieval_scenario(GATEWAY_SCENARIO_ID)
    assert result.retrieved_pids == first.pids()
    assert result.retrieved_tids == first.tids()


def test_reviewed_pid_recall_calculated_correctly() -> None:
    result = evaluate_tropic_retrieval_scenario(GATEWAY_SCENARIO_ID)
    expected = set(reviewed_reference(GATEWAY_SCENARIO_ID).expected_pids)
    retrieved = set(result.retrieved_pids)
    assert result.pid_recall == quality_rate(len(retrieved & expected), len(expected))
    assert result.pid_recall == 1.0
    firmware = evaluate_tropic_retrieval_scenario("firmware_update")
    assert firmware.reference.expected_pids == ["PID-21"]
    assert firmware.pid_recall == quality_rate(len(set(firmware.retrieved_pids) & {"PID-21"}), 1)


def test_reviewed_tid_recall_none_when_not_evaluated() -> None:
    result = evaluate_tropic_retrieval_scenario(GATEWAY_SCENARIO_ID)
    assert result.reference.tid_status == "not_evaluated"
    assert result.tid_recall is None
    http = evaluate_tropic_retrieval_scenario("http_service")
    assert http.pid_recall is None
    assert http.tid_recall is None
    assert quality_rate(0, 0) is None


def test_zero_denominator_metrics_are_none() -> None:
    empty = evaluate_tropic_retrieval_scenario("unknown_security_properties")
    if empty.retrieved_records == 0:
        assert empty.irrelevant_retrieval_rate is None
        assert empty.unreviewed_retrieval_rate is None
    assert empty.pid_recall is None
    assert empty.tid_recall is None


def test_retrieval_reasons_are_preserved() -> None:
    result = evaluate_tropic_retrieval_scenario(GATEWAY_SCENARIO_ID)
    assert result.hits
    assert all(hit.reasons for hit in result.hits)
    allowed = {
        "matched_surface_label",
        "matched_vector_label",
        "matched_emb3d_pid",
        "matched_emb3d_tid",
    }
    for hit in result.hits:
        assert set(hit.reasons) <= allowed
        assert hit.reason_categories
    assert result.reason_category_counts


def test_negative_controls_are_explicit() -> None:
    report = evaluate_tropic_retrieval()
    unknown = next(row for row in report.scenarios if row.scenario_id == "unknown_security_properties")
    http = next(row for row in report.scenarios if row.scenario_id == "http_service")
    https = next(row for row in report.scenarios if row.scenario_id == "https_service")
    assert unknown.reference.pid_status == "not_evaluated"
    assert http.reference.pid_status == "not_evaluated"
    assert https.unreviewed_records == https.retrieved_records
    assert isinstance(unknown.negative_control_failures, list)
    assert isinstance(report.negative_control_failures, list)


def test_no_canonical_model_mutation() -> None:
    model = _build_model(GATEWAY_SCENARIO_ID)
    before = fingerprint(model)
    retrieve_tropic_knowledge(model)
    evaluate_tropic_retrieval_scenario(GATEWAY_SCENARIO_ID)
    assert fingerprint(model) == before
    counts = pipeline_counts(model).model_dump()
    assert counts == GATEWAY_EXPECTED_COUNTS[(GATEWAY_SCENARIO_ID, GATEWAY_REFERENCE_VERSION)]


def test_evaluation_module_does_not_call_llm() -> None:
    source = inspect.getsource(eval_module)
    lowered = source.lower()
    assert "nvidia" not in lowered
    assert "gemini" not in lowered
    assert "run_ai_analysis" not in source
    assert "MockLLMProvider" not in source
    assert "httpx" not in lowered


def test_classify_relevant_irrelevant_unreviewed() -> None:
    provenance = TropicProvenance(
        source_file="catalog-mitre/physical.yaml",
        record_id="x",
        catalog="physical",
    )
    hit = TropicKnowledgeHit(
        record_id="physical:jtag_reactivation",
        attack="JTAG",
        pids=["PID-15"],
        tids=["TID-105"],
        provenance=provenance,
        reasons=["matched_emb3d_pid"],
    )
    reviewed = ReviewedReference(pid_status="reviewed", tid_status="not_evaluated", expected_pids=["PID-15"])
    assert _classify_hit(hit, reviewed).classification == "relevant"
    other = hit.model_copy(update={"pids": ["PID-11"], "record_id": "physical:other"})
    assert _classify_hit(other, reviewed).classification == "irrelevant"
    none = ReviewedReference(pid_status="not_evaluated", tid_status="not_evaluated")
    assert _classify_hit(hit, none).classification == "unreviewed"


def test_existing_suites_still_pass() -> None:
    for case_id in list_project_eval_cases():
        assert evaluate_project_scenario(case_id).passed
    assert evaluate_project_ai_mock().passed
    assert evaluate_tropic_ai_mock().passed
    assert run_end_to_end_benchmark().passed
