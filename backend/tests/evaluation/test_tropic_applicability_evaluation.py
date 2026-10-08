from __future__ import annotations

import inspect

from app.ai.knowledge import retrieve_tropic_knowledge
from app.evaluation.kimi_run import fingerprint
from app.evaluation.project_evaluation import (
    GATEWAY_EXPECTED_COUNTS,
    GATEWAY_REFERENCE_VERSION,
    GATEWAY_SCENARIO_ID,
    pipeline_counts,
)
from app.evaluation.tropic_applicability_evaluation import (
    SCHEMA_VERSION,
    evaluate_tropic_applicability,
    evaluate_tropic_applicability_scenario,
)
from app.evaluation.tropic_retrieval_diagnostics import evaluate_tropic_retrieval_diagnostics_scenario
from app.evaluation.tropic_retrieval_evaluation import (
    GATEWAY_CURRENT_RECORD_IDS,
    _build_model,
    evaluate_tropic_retrieval_scenario,
)


def test_schema_and_gateway_candidates_unchanged() -> None:
    report = evaluate_tropic_applicability()
    assert report.schema_version == SCHEMA_VERSION
    assert report.schema_version == "tropic_applicability_eval_v1"
    assert report.candidate_ids_unchanged is True
    gateway = evaluate_tropic_applicability_scenario(GATEWAY_SCENARIO_ID)
    assert gateway.candidate_record_ids == GATEWAY_CURRENT_RECORD_IDS
    assert gateway.candidate_count == 12
    v1 = evaluate_tropic_retrieval_scenario(GATEWAY_SCENARIO_ID)
    assert v1.retrieved_record_ids == GATEWAY_CURRENT_RECORD_IDS
    assert v1.pid_recall == 1.0
    assert v1.concept_eval.direct_precision is not None


def test_gateway_applicability_classifications() -> None:
    result = evaluate_tropic_applicability_scenario(GATEWAY_SCENARIO_ID)
    by_id = {hit.record_id: hit.filter_classification for hit in result.hits}
    assert by_id["physical:jtag_reactivation"] == "direct"
    assert by_id["software:boot_cf_sca"] == "direct" or by_id["software:code_exe"] == "direct"
    assert by_id["fido:sca_deb"] != "direct"
    assert result.unresolved_count != result.filtered_not_relevant_count or result.unresolved_count == 0
    assert all(hit.supporting_tid_ids == [] for hit in result.hits)


def test_debug_firmware_peripheral_and_dma() -> None:
    debug = evaluate_tropic_applicability_scenario("debug_interfaces")
    debug_ids = {hit.record_id: hit.filter_classification for hit in debug.hits}
    assert debug_ids["physical:jtag_reactivation"] == "direct"
    for record_id in ("fido:sca_deb", "fido:sca_i2c", "fido:sca_sk_fi", "fido:sca_sk_microecc"):
        assert debug_ids[record_id] != "direct"
    firmware = evaluate_tropic_applicability_scenario("firmware_update")
    firmware_ids = {hit.record_id: hit.filter_classification for hit in firmware.hits}
    assert firmware_ids["software:fw_verif_skip"] == "direct"
    assert firmware_ids["software:boot_cf_sca"] == "direct"
    assert firmware_ids["software:code_exe"] == "direct"
    assert firmware_ids["fido:sca_deb"] != "direct"
    assert firmware_ids["physical:fi_dbg"] != "direct"
    peripheral = evaluate_tropic_applicability_scenario("peripheral_gateway")
    peri = {hit.record_id: hit.filter_classification for hit in peripheral.hits}
    assert peri["physical:bus_tampering"] == "direct"
    assert peri["software:bus_contention"] == "not_relevant"
    raw = retrieve_tropic_knowledge(_build_model("peripheral_gateway"))
    assert "software:bus_contention" in raw.record_ids()


def test_unknown_and_http_stay_empty() -> None:
    unknown = evaluate_tropic_applicability_scenario("unknown_security_properties")
    http = evaluate_tropic_applicability_scenario("http_service")
    assert unknown.candidate_count == 0
    assert http.candidate_count == 0
    assert unknown.direct_precision is None
    assert unknown.applicable_direct_count == 0


def test_diagnostics_and_no_mutation() -> None:
    from app.evaluation import tropic_applicability_evaluation as eval_module
    from app.knowledge.tropic import applicability as app_module

    for module in (eval_module, app_module):
        source = inspect.getsource(module)
        lowered = source.lower()
        assert "nvidia" not in lowered
        assert "gemini" not in lowered
        assert "run_ai_analysis" not in source
        assert "httpx" not in lowered
    model = _build_model(GATEWAY_SCENARIO_ID)
    before = fingerprint(model)
    evaluate_tropic_applicability_scenario(GATEWAY_SCENARIO_ID)
    evaluate_tropic_retrieval_diagnostics_scenario(GATEWAY_SCENARIO_ID)
    assert fingerprint(model) == before
    assert pipeline_counts(model).model_dump() == GATEWAY_EXPECTED_COUNTS[(GATEWAY_SCENARIO_ID, GATEWAY_REFERENCE_VERSION)]
    diag = evaluate_tropic_retrieval_diagnostics_scenario(GATEWAY_SCENARIO_ID)
    assert diag.retrieved_record_ids == GATEWAY_CURRENT_RECORD_IDS
    result = evaluate_tropic_applicability_scenario(GATEWAY_SCENARIO_ID)
    for hit in result.hits:
        assert "evidence_refs" not in hit.model_dump()
