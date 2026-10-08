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
from app.evaluation.tropic_applicability_evaluation import evaluate_tropic_applicability_scenario
from app.evaluation.tropic_applicability_holdout import (
    HOLDOUT_REFERENCES,
    SCHEMA_VERSION,
    HoldoutReference,
    evaluate_tropic_applicability_holdout,
)
from app.evaluation.tropic_retrieval_diagnostics import evaluate_tropic_retrieval_diagnostics_scenario
from app.evaluation.tropic_retrieval_evaluation import (
    GATEWAY_CURRENT_RECORD_IDS,
    _build_model,
    evaluate_tropic_retrieval_scenario,
)
from app.evaluation.tropic_retrieval_references import REVIEWED_TROPIC_REFERENCES

_BACKEND = Path(__file__).resolve().parents[2]
_RETRIEVE_SHA256 = "be497d93b92f4154c051d500d3ee2cacb0d55714c88a533cd5898305f772c900"
_DICTIONARIES_SHA256 = "ee45faa7b36704ae536e7fc95d909a9f89ab678639d183b7ce9c855939cd59df"
_FROZEN_HOLDOUT_EXPECTATIONS = (
    ("firmware_update", "software:mal_firmw", "direct"),
    ("firmware_update", "physical:uv_erase", "conditional"),
    ("debug_interfaces", "physical:fi_voltage_instructionskip", "conditional"),
    ("debug_interfaces", "fido:sca_sk_emfi", "not_relevant"),
    ("peripheral_gateway", "software:evict_reload", "not_relevant"),
    ("connected_sensor_gateway", "software:data_extraction", "not_relevant"),
)


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_frozen_implementation_hashes() -> None:
    tropic = _BACKEND / "app" / "knowledge" / "tropic"
    assert _sha256(tropic / "retrieve.py") == _RETRIEVE_SHA256
    assert _sha256(tropic / "dictionaries.py") == _DICTIONARIES_SHA256


def test_holdout_expected_labels_remain_frozen() -> None:
    actual = tuple((item.scenario_id, item.record_id, item.expected_classification) for item in HOLDOUT_REFERENCES)
    assert actual == _FROZEN_HOLDOUT_EXPECTATIONS


def test_holdout_schema_and_independence_from_v2() -> None:
    with pytest.raises(ValidationError):
        HoldoutReference(
            scenario_id="firmware_update",
            record_id="software:mal_firmw",
            architecture_concept="Firmware Update",
            expected_classification="direct",
            review_rationale="x",
            holdout_reason="y",
            rule_family="firmware_bootloader",
            extra_field="no",  # type: ignore[call-arg]
        )
    v2_ids = {(item.scenario_id, record_id) for item in REVIEWED_TROPIC_REFERENCES for record_id in item.expected_record_ids}
    holdout_ids = {(item.scenario_id, item.record_id) for item in HOLDOUT_REFERENCES}
    assert not (v2_ids & holdout_ids)
    assert len(holdout_ids) == len(HOLDOUT_REFERENCES)
    record_ids = [item.record_id for item in HOLDOUT_REFERENCES]
    assert len(record_ids) == len(set(record_ids))
    expected = {item.expected_classification for item in HOLDOUT_REFERENCES}
    assert {"direct", "conditional", "not_relevant"} <= expected


def test_holdout_evaluation_is_deterministic() -> None:
    first = evaluate_tropic_applicability_holdout()
    second = evaluate_tropic_applicability_holdout()
    assert first.schema_version == SCHEMA_VERSION
    assert first.schema_version == "tropic_applicability_holdout_v1"
    assert first.repeatable is True
    assert first.model_dump() == second.model_dump()
    assert [item.record_id for item in first.results] == [item.record_id for item in HOLDOUT_REFERENCES]


def test_classes_confusion_matrix_and_denominators() -> None:
    report = evaluate_tropic_applicability_holdout()
    assert report.holdout_count == len(HOLDOUT_REFERENCES)
    assert report.correct_count + report.incorrect_count == report.holdout_count
    assert report.accuracy == quality_rate(report.correct_count, report.holdout_count)
    matrix = report.confusion_matrix
    total = sum(count for row in matrix.values() for count in row.values())
    assert total == report.holdout_count
    for expected, row in matrix.items():
        for actual, count in row.items():
            matches = sum(
                1
                for item in report.results
                if item.expected_classification == expected and item.actual_classification == actual
            )
            assert count == matches
    assert "unresolved" in matrix
    assert quality_rate(0, 0) is None
    for item in report.results:
        assert item.actual_classification in {"direct", "conditional", "not_relevant", "unresolved"}
        if not item.retrieved and item.correct:
            assert item.mismatch_reason in {"", "not_retrieved"}
        if not item.retrieved and not item.correct:
            assert "not_retrieved" in item.mismatch_reason
    families = {item.family: item for item in report.rule_families}
    assert families["dma_exclusion"].status == "not_evaluated"
    assert families["bus_peripheral"].status == "not_evaluated"


def test_candidate_retrieval_and_prior_evals_unchanged() -> None:
    gateway = evaluate_tropic_retrieval_scenario(GATEWAY_SCENARIO_ID)
    assert gateway.retrieved_record_ids == GATEWAY_CURRENT_RECORD_IDS
    assert gateway.pid_recall == 1.0
    assert gateway.concept_eval.schema_version == "tropic_retrieval_eval_v2"
    diag = evaluate_tropic_retrieval_diagnostics_scenario(GATEWAY_SCENARIO_ID)
    assert diag.retrieved_record_ids == GATEWAY_CURRENT_RECORD_IDS
    applicability = evaluate_tropic_applicability_scenario(GATEWAY_SCENARIO_ID)
    assert applicability.candidate_record_ids == GATEWAY_CURRENT_RECORD_IDS
    model = _build_model(GATEWAY_SCENARIO_ID)
    assert retrieve_tropic_knowledge(model).record_ids() == GATEWAY_CURRENT_RECORD_IDS


def test_no_llm_and_no_model_mutation() -> None:
    from app.evaluation import tropic_applicability_holdout as module

    source = inspect.getsource(module)
    lowered = source.lower()
    assert "nvidia" not in lowered
    assert "gemini" not in lowered
    assert "run_ai_analysis" not in source
    assert "httpx" not in lowered
    model = _build_model(GATEWAY_SCENARIO_ID)
    before = fingerprint(model)
    evaluate_tropic_applicability_holdout()
    assert fingerprint(model) == before
    assert pipeline_counts(model).model_dump() == GATEWAY_EXPECTED_COUNTS[(GATEWAY_SCENARIO_ID, GATEWAY_REFERENCE_VERSION)]
