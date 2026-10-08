from __future__ import annotations

import inspect
from pathlib import Path

import pytest
from pydantic import ValidationError

from app.evaluation.project_evaluation import evaluate_project_scenario
from app.evaluation.source_alignment_evaluation import evaluate_source_alignment
from app.evaluation.source_alignment_gap import (
    SCHEMA_VERSION,
    SourceAlignmentGapReport,
    _property_rows,
    evaluate_source_alignment_gap,
    format_summary,
    write_artifacts,
)
from app.model.enums import SecurityStatus
from app.security.drift.source_alignment import align_and_compare
from app.security.drift.source_cases import case_models


def test_schema_repeatable_and_not_a_quality_score(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        SourceAlignmentGapReport(generated_at="x", extra_field="no")  # type: ignore[call-arg]
    report = evaluate_source_alignment_gap()
    second = evaluate_source_alignment_gap()
    assert report.schema_version == SCHEMA_VERSION == "source_alignment_gap_v1"
    assert report.repeatable
    left = report.model_dump(mode="json")
    right = second.model_dump(mode="json")
    left.pop("generated_at")
    right.pop("generated_at")
    assert left == right
    dumped = str(left).lower()
    assert "winner" not in dumped
    source = inspect.getsource(inspect.getmodule(evaluate_source_alignment_gap))  # type: ignore[arg-type]
    assert "gemini" not in source.lower()
    assert "nvidia" not in source.lower()
    json_path, md_path = write_artifacts(report, tmp_path)
    assert json_path.is_file() and md_path.is_file()
    assert "not themselves evidence of insecurity" in format_summary(report)


def test_gateway_reproduces_task_182_matches() -> None:
    report = evaluate_source_alignment_gap()
    assert {"MQTT", "JTAG", "UART", "Flash"} <= set(report.gateway_matched)
    arch_un = {item.entity_id: item for item in report.unmatched if item.side == "architecture" and item.kind != "data_flow"}
    src_un = {item.entity_id: item for item in report.unmatched if item.side == "implementation" and item.kind != "data_flow"}
    assert {"Handler", "JTAG", "UART", "MQTT", "MCU", "Update", "Update__interface"} <= set(arch_un)
    assert {
        "src_cmp_embedded_probe",
        "src_iface_dma",
        "src_iface_gpio",
        "src_iface_i2c",
        "src_iface_mmio",
        "src_iface_network",
        "src_iface_proto_http",
        "src_iface_proto_https",
        "src_iface_spi",
    } <= set(src_un)
    assert arch_un["JTAG"].reason == "different_granularity"
    assert arch_un["UART"].reason == "different_granularity"
    assert arch_un["MQTT"].reason == "different_granularity"
    assert src_un["src_iface_spi"].reason == "representation_mismatch"
    assert src_un["src_iface_i2c"].reason == "representation_mismatch"
    assert src_un["src_iface_dma"].reason == "missing_in_other_artifact"
    assert src_un["src_iface_proto_http"].reason == "missing_in_other_artifact"
    assert src_un["src_iface_proto_https"].reason == "missing_in_other_artifact"
    assert report.drift_findings == 0
    assert report.architecture_coverage.matched_flows == 0
    assert evaluate_source_alignment().gateway.drift_count == 0


def test_property_observability_unknown_is_not_no_drift() -> None:
    intended, observed = case_models("C")
    alignment, _ = align_and_compare(intended, observed)
    rows = _property_rows(intended, observed, alignment)
    enc = next(item for item in rows if item.property_name == "encryption")
    assert enc.observability == "unknown_on_source"
    assert enc.comparable is False
    assert intended.interfaces[0].encrypted is SecurityStatus.enabled


def test_synthetic_cases_pass() -> None:
    report = evaluate_source_alignment_gap()
    by_id = {item.case_id: item for item in report.synthetic_cases}
    assert by_id["A"].actual_methods == ["normalized_name"]
    assert by_id["B"].actual_methods == ["protocol_type"]
    assert by_id["C"].actual_methods == ["storage_semantics"]
    assert by_id["D"].actual_methods == []
    assert "ambiguous" in by_id["D"].unmatched_reasons
    assert "missing_in_other_artifact" in by_id["E"].unmatched_reasons
    assert "missing_in_other_artifact" in by_id["F"].unmatched_reasons
    assert all(item.passed for item in report.synthetic_cases)


def test_rq_answers_are_derived() -> None:
    report = evaluate_source_alignment_gap()
    questions = [item.question for item in report.research_answers]
    assert questions == ["RQ1", "RQ2", "RQ3", "RQ4", "RQ5"]
    assert all(item.answer for item in report.research_answers)
    arch = report.architecture_coverage
    assert arch.components == 6
    assert arch.interfaces == 4
    assert arch.datastores == 1
    assert arch.flows == 8
    assert arch.matched_interfaces == 3
    assert arch.matched_datastores == 1
    assert arch.matched_components == 0
    assert report.property_totals.comparable_property_pairs >= 1
    assert report.property_totals.unknown_property_pairs >= 1


def test_gateway_baseline_and_182_untouched() -> None:
    counts = evaluate_project_scenario("connected_sensor_gateway_analysis_only").analysis.actual_counts
    assert (
        counts.component_count,
        counts.interface_count,
        counts.data_flow_count,
        counts.attack_surface_count,
        counts.threat_count,
        counts.attack_tree_count,
        counts.security_test_count,
        counts.validation_result_count,
    ) == (6, 4, 8, 15, 58, 58, 117, 117)
    alignment_src = inspect.getsource(inspect.getmodule(align_and_compare))  # type: ignore[arg-type]
    assert "embedding" not in alignment_src.lower()
    assert "gemini" not in alignment_src.lower()


def test_write_repo_artifacts() -> None:
    report = evaluate_source_alignment_gap()
    json_path, md_path = write_artifacts(report)
    assert json_path.name.startswith("source_alignment_gap_")
    assert md_path.name.endswith("_summary.md")
