from __future__ import annotations

import inspect

import pytest
from pydantic import ValidationError

from app.ai.knowledge import retrieve_tropic_knowledge
from app.evaluation.physical_security_fixtures import SYNTHETIC_INJECTED_RECORD_IDS, synthetic_fixtures
from app.evaluation.project_evaluation import GATEWAY_SCENARIO_ID
from app.evaluation.tropic_applicability_evaluation import evaluate_tropic_applicability
from app.evaluation.tropic_applicability_evaluation_v2 import (
    SCHEMA_VERSION,
    ScenarioApplicabilityEvalV2,
    evaluate_synthetic_physical_scenario,
    evaluate_tropic_applicability_v2,
)
from app.evaluation.tropic_applicability_holdout import HOLDOUT_REFERENCES, evaluate_tropic_applicability_holdout
from app.evaluation.tropic_retrieval_evaluation import GATEWAY_CURRENT_RECORD_IDS, _build_model


def test_v2_schema_and_kinds() -> None:
    with pytest.raises(ValidationError):
        ScenarioApplicabilityEvalV2(
            scenario_id="x",
            scenario_kind="synthetic",
            candidate_record_ids=[],
            applicable_record_ids=[],
            candidate_count=0,
            applicable_direct_count=0,
            applicable_conditional_count=0,
            filtered_not_relevant_count=0,
            unresolved_count=0,
            extra_field="no",  # type: ignore[call-arg]
        )
    report = evaluate_tropic_applicability_v2()
    assert report.schema_version == SCHEMA_VERSION
    assert report.schema_version == "tropic_applicability_eval_v2"
    assert report.production_count == 8
    assert report.synthetic_count == 4
    assert report.candidate_ids_unchanged is True
    kinds = {item.scenario_kind for item in report.scenarios}
    assert kinds == {"production", "synthetic"}
    v1 = evaluate_tropic_applicability()
    assert v1.schema_version == "tropic_applicability_eval_v1"
    production = [item for item in report.scenarios if item.scenario_kind == "production"]
    assert [item.scenario_id for item in production] == [item.scenario_id for item in v1.scenarios]


def test_synthetic_fi_classifications() -> None:
    voltage = evaluate_synthetic_physical_scenario("synth_voltage_glitch")
    emfi = evaluate_synthetic_physical_scenario("synth_emfi")
    jtag = evaluate_synthetic_physical_scenario("synth_jtag")
    pads = evaluate_synthetic_physical_scenario("synth_test_pad")
    for row in (voltage, emfi, jtag, pads):
        assert row.scenario_kind == "synthetic"
        assert row.candidate_record_ids == list(SYNTHETIC_INJECTED_RECORD_IDS)
        by_id = {hit.record_id: hit.filter_classification for hit in row.hits}
        assert by_id["fido:sca_sk_emfi"] == "not_relevant"
    voltage_ids = {hit.record_id: hit.filter_classification for hit in voltage.hits}
    emfi_ids = {hit.record_id: hit.filter_classification for hit in emfi.hits}
    assert voltage_ids["physical:fi_voltage_instructionskip"] == "direct"
    assert emfi_ids["physical:fi_voltage_instructionskip"] == "direct"
    jtag_ids = {hit.record_id: hit.filter_classification for hit in jtag.hits}
    assert jtag_ids["physical:fi_voltage_instructionskip"] == "unresolved"
    assert jtag_ids["physical:fi_dbg"] == "conditional"
    pad_ids = {hit.record_id: hit.filter_classification for hit in pads.hits}
    assert pad_ids["physical:fi_voltage_instructionskip"] == "unresolved"
    assert pad_ids["physical:fi_voltage_instructionskip"] != "not_relevant"


def test_holdout_and_retrieval_ids_unchanged() -> None:
    holdout = evaluate_tropic_applicability_holdout()
    expected = tuple((item.scenario_id, item.record_id, item.expected_classification) for item in HOLDOUT_REFERENCES)
    assert expected == (
        ("firmware_update", "software:mal_firmw", "direct"),
        ("firmware_update", "physical:uv_erase", "conditional"),
        ("debug_interfaces", "physical:fi_voltage_instructionskip", "conditional"),
        ("debug_interfaces", "fido:sca_sk_emfi", "not_relevant"),
        ("peripheral_gateway", "software:evict_reload", "not_relevant"),
        ("connected_sensor_gateway", "software:data_extraction", "not_relevant"),
    )
    voltage = next(
        item for item in holdout.results if item.record_id == "physical:fi_voltage_instructionskip"
    )
    assert voltage.actual_classification in {"conditional", "unresolved"}
    assert voltage.actual_classification != "not_relevant"
    model = _build_model(GATEWAY_SCENARIO_ID)
    assert retrieve_tropic_knowledge(model).record_ids() == GATEWAY_CURRENT_RECORD_IDS
    fixtures = synthetic_fixtures()
    assert set(fixtures) == {"synth_voltage_glitch", "synth_emfi", "synth_jtag", "synth_test_pad"}


def test_no_llm_and_no_record_id_switches() -> None:
    from app.evaluation import tropic_applicability_evaluation_v2 as eval_module
    from app.evaluation import physical_security_fixtures as fixture_module
    from app.knowledge.tropic import applicability as app_module

    for module in (eval_module, fixture_module, app_module):
        source = inspect.getsource(module)
        lowered = source.lower()
        assert "record_id ==" not in source
        assert "nvidia" not in lowered
        assert "gemini" not in lowered
        assert "run_ai_analysis" not in source
        assert "httpx" not in lowered
