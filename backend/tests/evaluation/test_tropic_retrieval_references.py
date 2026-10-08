from __future__ import annotations

import hashlib
import inspect
from pathlib import Path

import pytest
from pydantic import ValidationError

from app.evaluation.metrics import quality_rate
from app.evaluation.project_evaluation import GATEWAY_SCENARIO_ID
from app.evaluation.tropic_retrieval_evaluation import (
    GATEWAY_CURRENT_RECORD_IDS,
    RECORD_REF_SCHEMA,
    SCHEMA_VERSION,
    evaluate_tropic_retrieval,
    evaluate_tropic_retrieval_scenario,
)
from app.evaluation.tropic_retrieval_references import (
    REVIEWED_TROPIC_REFERENCES,
    ReviewedTropicReference,
    expected_record_ids,
    reference_for,
)

_BACKEND = Path(__file__).resolve().parents[2]
_RETRIEVE_SHA256 = "be497d93b92f4154c051d500d3ee2cacb0d55714c88a533cd5898305f772c900"
_DICTIONARIES_SHA256 = "ee45faa7b36704ae536e7fc95d909a9f89ab678639d183b7ce9c855939cd59df"


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_retriever_files_unchanged_for_task_1_56() -> None:
    retrieve = _BACKEND / "app" / "knowledge" / "tropic" / "retrieve.py"
    dictionaries = _BACKEND / "app" / "knowledge" / "tropic" / "dictionaries.py"
    assert _sha256(retrieve) == _RETRIEVE_SHA256
    assert _sha256(dictionaries) == _DICTIONARIES_SHA256


def test_reviewed_reference_schema_forbids_extra() -> None:
    with pytest.raises(ValidationError):
        ReviewedTropicReference(
            scenario_id="connected_sensor_gateway",
            architecture_concept="JTAG",
            expected_record_ids=["physical:jtag_reactivation"],
            relevance="direct",
            rationale="x",
            extra_field="no",  # type: ignore[call-arg]
        )


def test_v1_schema_and_gateway_record_set_unchanged() -> None:
    result = evaluate_tropic_retrieval_scenario(GATEWAY_SCENARIO_ID)
    assert result.schema_version == SCHEMA_VERSION
    assert result.schema_version == "tropic_retrieval_eval_v1"
    assert result.pid_recall == 1.0
    assert result.retrieved_record_ids == GATEWAY_CURRENT_RECORD_IDS
    assert result.concept_eval.schema_version == RECORD_REF_SCHEMA
    report = evaluate_tropic_retrieval()
    assert report.schema_version == SCHEMA_VERSION
    assert report.record_ref_schema == RECORD_REF_SCHEMA


def test_gateway_concept_classifications_are_deterministic() -> None:
    result = evaluate_tropic_retrieval_scenario(GATEWAY_SCENARIO_ID)
    by_id = {hit.record_id: hit.relevance for hit in result.concept_eval.hits}
    assert by_id["physical:jtag_reactivation"] == "direct"
    assert by_id["physical:bus_tampering"] == "direct"
    assert by_id["software:boot_cf_sca"] == "direct"
    assert by_id["software:code_exe"] == "direct"
    assert by_id["physical:fi_dbg"] == "conditional"
    assert by_id["physical:attack_15"] == "conditional"
    assert by_id["software:buff_overflow_fi"] == "conditional"
    assert by_id["fido:sca_deb"] == "not_relevant"
    assert by_id["fido:sca_i2c"] == "not_relevant"
    assert by_id["fido:sca_sk_fi"] == "not_relevant"
    assert by_id["fido:sca_sk_microecc"] == "not_relevant"
    assert by_id["software:bus_contention"] == "not_relevant"
    assert result.concept_eval.not_reviewed_records == 0
    assert result.concept_eval.reviewed_applicability_records == 12
    assert result.concept_eval.expected_direct_tid_ids == []
    assert result.concept_eval.tid_status == "not_evaluated"


def test_pid_relevant_is_not_the_same_as_concept_direct() -> None:
    result = evaluate_tropic_retrieval_scenario(GATEWAY_SCENARIO_ID)
    pid_relevant = {hit.record_id for hit in result.hits if hit.classification == "relevant"}
    direct = {hit.record_id for hit in result.concept_eval.hits if hit.relevance == "direct"}
    assert "fido:sca_deb" in pid_relevant
    assert "fido:sca_deb" not in direct
    assert direct < pid_relevant


def test_direct_precision_excludes_not_reviewed_from_denominator() -> None:
    gateway = evaluate_tropic_retrieval_scenario(GATEWAY_SCENARIO_ID)
    direct = sum(1 for hit in gateway.concept_eval.hits if hit.relevance == "direct")
    reviewed = gateway.concept_eval.reviewed_applicability_records
    assert gateway.concept_eval.direct_precision == quality_rate(direct, reviewed)
    assert gateway.concept_eval.direct_precision == quality_rate(4, 12)
    unknown = evaluate_tropic_retrieval_scenario("unknown_security_properties")
    assert unknown.retrieved_records == 0
    assert unknown.concept_eval.reviewed_applicability_records == 0
    assert unknown.concept_eval.direct_precision is None
    assert unknown.concept_eval.direct_recall is None
    assert unknown.concept_eval.conditional_coverage is None
    http = evaluate_tropic_retrieval_scenario("http_service")
    https = evaluate_tropic_retrieval_scenario("https_service")
    assert http.retrieved_records == 0
    assert https.retrieved_records == 0
    assert http.concept_eval.direct_precision is None
    assert https.pid_recall is None


def test_dma_bus_contention_is_reviewed_not_relevant() -> None:
    gateway = evaluate_tropic_retrieval_scenario(GATEWAY_SCENARIO_ID)
    peripheral = evaluate_tropic_retrieval_scenario("peripheral_gateway")
    for result in (gateway, peripheral):
        hit = next(item for item in result.concept_eval.hits if item.record_id == "software:bus_contention")
        assert hit.relevance == "not_relevant"
        assert "dma" in hit.review_rationale.lower()
        assert any(item.endswith("dma_knowledge:software:bus_contention") or item == "dma_knowledge:software:bus_contention" for item in result.negative_control_failures)
    report = evaluate_tropic_retrieval()
    assert any("dma_knowledge:software:bus_contention" in item for item in report.negative_control_failures)


def test_firmware_and_debug_labels_follow_yaml_concept_not_pid() -> None:
    firmware = evaluate_tropic_retrieval_scenario("firmware_update")
    by_id = {hit.record_id: hit.relevance for hit in firmware.concept_eval.hits}
    assert by_id["software:fw_verif_skip"] == "direct"
    assert by_id["software:boot_cf_sca"] == "direct"
    assert by_id["software:code_exe"] == "direct"
    assert by_id["software:timing_info"] == "conditional"
    assert by_id["fido:sca_deb"] == "not_relevant"
    assert firmware.concept_eval.not_reviewed_records == 0
    debug = evaluate_tropic_retrieval_scenario("debug_interfaces")
    debug_ids = {hit.record_id: hit.relevance for hit in debug.concept_eval.hits}
    assert debug_ids["physical:jtag_reactivation"] == "direct"
    assert debug_ids["fido:sca_i2c"] == "not_relevant"
    peripheral = evaluate_tropic_retrieval_scenario("peripheral_gateway")
    peri = {hit.record_id: hit.relevance for hit in peripheral.concept_eval.hits}
    assert peri["physical:bus_tampering"] == "direct"
    assert peri["fido:sca_i2c"] == "not_relevant"


def test_every_labeled_record_has_rationale_and_lookup() -> None:
    for row in REVIEWED_TROPIC_REFERENCES:
        assert row.rationale
        assert row.review_status == "reviewed"
        assert row.relevance != "not_reviewed"
        looked = reference_for(row.scenario_id, row.expected_record_ids[0])
        assert looked == row
    assert expected_record_ids(GATEWAY_SCENARIO_ID, "direct") == [
        "physical:jtag_reactivation",
        "physical:bus_tampering",
        "software:boot_cf_sca",
        "software:code_exe",
    ]


def test_evaluation_modules_do_not_call_llm() -> None:
    from app.evaluation import tropic_retrieval_evaluation as eval_module
    from app.evaluation import tropic_retrieval_references as ref_module

    for module in (eval_module, ref_module):
        source = inspect.getsource(module)
        lowered = source.lower()
        assert "nvidia" not in lowered
        assert "gemini" not in lowered
        assert "run_ai_analysis" not in source
        assert "MockLLMProvider" not in source
        assert "httpx" not in lowered
