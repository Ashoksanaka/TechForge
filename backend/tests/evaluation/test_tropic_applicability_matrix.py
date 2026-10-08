from __future__ import annotations

import inspect

import pytest
from pydantic import ValidationError

from app.ai.knowledge import architecture_capabilities, retrieve_tropic_knowledge
from app.evaluation.kimi_run import fingerprint
from app.evaluation.project_evaluation import (
    GATEWAY_EXPECTED_COUNTS,
    GATEWAY_REFERENCE_VERSION,
    GATEWAY_SCENARIO_ID,
    pipeline_counts,
)
from app.evaluation.tropic_applicability_evaluation import evaluate_tropic_applicability
from app.evaluation.tropic_applicability_evaluation_v2 import evaluate_tropic_applicability_v2
from app.evaluation.tropic_applicability_holdout import HOLDOUT_REFERENCES, evaluate_tropic_applicability_holdout
from app.evaluation.tropic_applicability_matrix import (
    MATRIX_CASES,
    SCHEMA_VERSION,
    MatrixCase,
    evaluate_tropic_applicability_matrix,
    load_matrix_fixture,
)
from app.evaluation.tropic_retrieval_diagnostics import evaluate_tropic_retrieval_diagnostics_scenario
from app.evaluation.tropic_retrieval_evaluation import (
    GATEWAY_CURRENT_RECORD_IDS,
    _build_model,
    evaluate_tropic_retrieval_scenario,
)


_FROZEN_EXPECTED = tuple((item.case_id, item.expected_classification, item.tropic_record_id) for item in MATRIX_CASES)


def test_unique_case_ids_and_frozen_expected() -> None:
    ids = [item.case_id for item in MATRIX_CASES]
    assert len(ids) == len(set(ids))
    pairs = [(item.architecture_fixture, item.tropic_record_id) for item in MATRIX_CASES if item.tropic_record_id]
    assert len(pairs) == len(set(pairs))
    for item in MATRIX_CASES:
        assert item.expected_classification in {
            "direct",
            "conditional",
            "not_relevant",
            "unresolved",
            "not_evaluated",
        }
        assert item.review_rationale
    assert _FROZEN_EXPECTED == tuple((item.case_id, item.expected_classification, item.tropic_record_id) for item in MATRIX_CASES)


def test_schema_forbids_extra_and_is_deterministic() -> None:
    with pytest.raises(ValidationError):
        MatrixCase(
            case_id="x",
            architecture_fixture="synth_jtag",
            capability_family="debug",
            expected_classification="direct",
            review_rationale="r",
            extra_field="no",  # type: ignore[call-arg]
        )
    first = evaluate_tropic_applicability_matrix()
    second = evaluate_tropic_applicability_matrix()
    assert first.schema_version == SCHEMA_VERSION
    assert first.schema_version == "tropic_applicability_matrix_v1"
    assert first.model_dump() == second.model_dump()
    assert first.total_cases == len(MATRIX_CASES)
    assert first.evaluated_cases + first.not_evaluated_cases == first.total_cases
    assert first.passed + first.failed == first.evaluated_cases
    assert first.failures == []


def test_expected_not_derived_from_filter_source() -> None:
    from app.evaluation import tropic_applicability_matrix as module

    source = inspect.getsource(module)
    assert "MATRIX_CASES" in source
    assert "expected_classification=actual" not in source
    assert "expected = filtered" not in source


def test_four_classes_and_family_coverage() -> None:
    report = evaluate_tropic_applicability_matrix()
    evaluated = [item for item in report.results if item.expected_classification != "not_evaluated"]
    classes = {item.expected_classification for item in evaluated}
    assert {"direct", "conditional", "not_relevant", "unresolved"} <= classes
    by_id = {item.case_id: item for item in report.results}
    assert by_id["debug_jtag_x_jtag_reactivation"].actual_classification == "direct"
    assert by_id["debug_uart_x_attack_15"].actual_classification == "conditional"
    assert by_id["debug_jtag_x_fido_emfi"].actual_classification == "not_relevant"
    assert by_id["fi_jtag_only_x_voltage_glitch"].actual_classification == "unresolved"
    assert by_id["fi_jtag_only_x_voltage_glitch"].actual_classification != "not_relevant"
    families = {item.family: item for item in report.families}
    assert families["secure boot"].status == "not_evaluated"
    assert families["debug"].status == "evaluated"
    assert families["physical/FI"].status == "evaluated"


def test_jtag_uart_spi_firmware_mcu_invariants() -> None:
    jtag = architecture_capabilities(load_matrix_fixture("synth_jtag"))
    assert jtag.jtag is True
    assert jtag.fault_injection is False
    uart = architecture_capabilities(load_matrix_fixture("synth_uart"))
    assert uart.uart is True
    assert uart.fault_injection is False
    spi = architecture_capabilities(load_matrix_fixture("synth_spi"))
    assert spi.spi is True
    assert spi.dma is False
    i2c = architecture_capabilities(load_matrix_fixture("synth_i2c"))
    assert i2c.i2c is True
    assert i2c.dma is False
    firmware = architecture_capabilities(load_matrix_fixture("firmware_update"))
    assert firmware.firmware is True
    assert firmware.secure_boot is False
    assert firmware.root_of_trust is False
    mcu = architecture_capabilities(load_matrix_fixture("synth_mcu"))
    assert mcu.root_of_trust is False
    assert mcu.firmware is False
    report = evaluate_tropic_applicability_matrix()
    by_id = {item.case_id: item for item in report.results}
    assert by_id["bus_spi_x_dma_ad"].actual_classification == "not_relevant"
    assert by_id["fido_gateway_x_sca_deb"].actual_classification == "not_relevant"
    assert by_id["pid_overlap_not_direct"].actual_classification == "not_relevant"
    assert by_id["narrative_fi_not_capability"].actual_classification != "direct"
    assert all(item.supporting_tid_ids == [] for item in report.results)


def test_explicit_fi_and_fido_on_fi() -> None:
    report = evaluate_tropic_applicability_matrix()
    by_id = {item.case_id: item for item in report.results}
    assert by_id["fi_voltage_glitch_x_voltage_ad"].actual_classification == "direct"
    assert by_id["fi_emfi_x_voltage_ad"].actual_classification == "direct"
    assert by_id["fi_explicit_x_fi_dbg"].actual_classification == "direct"
    assert by_id["fido_auth_x_emfi"].actual_classification != "direct"


def test_no_record_id_switches_no_llm_no_mutation() -> None:
    from app.evaluation import tropic_applicability_matrix as matrix_module
    from app.knowledge.tropic import applicability as app_module

    for module in (matrix_module, app_module):
        source = inspect.getsource(module)
        lowered = source.lower()
        if module is app_module:
            assert "record_id ==" not in source
        assert "nvidia" not in lowered
        assert "gemini" not in lowered
        assert "run_ai_analysis" not in source
        assert "httpx" not in lowered
    model = _build_model(GATEWAY_SCENARIO_ID)
    before = fingerprint(model)
    evaluate_tropic_applicability_matrix()
    assert fingerprint(model) == before
    assert pipeline_counts(model).model_dump() == GATEWAY_EXPECTED_COUNTS[(GATEWAY_SCENARIO_ID, GATEWAY_REFERENCE_VERSION)]


def test_prior_evaluations_unchanged() -> None:
    gateway = evaluate_tropic_retrieval_scenario(GATEWAY_SCENARIO_ID)
    assert gateway.retrieved_record_ids == GATEWAY_CURRENT_RECORD_IDS
    assert gateway.concept_eval.schema_version == "tropic_retrieval_eval_v2"
    diag = evaluate_tropic_retrieval_diagnostics_scenario(GATEWAY_SCENARIO_ID)
    assert diag.retrieved_record_ids == GATEWAY_CURRENT_RECORD_IDS
    v1 = evaluate_tropic_applicability()
    assert v1.schema_version == "tropic_applicability_eval_v1"
    assert v1.candidate_ids_unchanged is True
    v2 = evaluate_tropic_applicability_v2()
    assert v2.schema_version == "tropic_applicability_eval_v2"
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
    assert retrieve_tropic_knowledge(_build_model(GATEWAY_SCENARIO_ID)).record_ids() == GATEWAY_CURRENT_RECORD_IDS
    voltage = next(item for item in holdout.results if item.record_id == "physical:fi_voltage_instructionskip")
    assert voltage.actual_classification != "not_relevant"
