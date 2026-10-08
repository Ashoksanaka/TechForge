from __future__ import annotations

import inspect
from pathlib import Path

import pytest
from pydantic import ValidationError

from app.evaluation.project_evaluation import evaluate_project_scenario
from app.evaluation.semantic_alignment_contract import (
    FROZEN_BASELINE,
    SAFETY_NO_RECALL_TRADEOFF,
    SAFETY_PREFER_UNMATCHED,
    SCHEMA_VERSION,
    SEMANTIC_ALIGNMENT_CASES,
    SemanticAlignmentContract,
    evaluate_semantic_alignment_contract,
    format_summary,
    write_artifacts,
)
from app.evaluation.source_alignment_gap import evaluate_source_alignment_gap
from app.security.drift.source_alignment import align_and_compare
from app.security.drift.source_cases import case_models


def test_schema_repeatable_freeze_and_cli_shape(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        SemanticAlignmentContract(generated_at="x", extra_field="no")  # type: ignore[call-arg]
    report = evaluate_semantic_alignment_contract()
    second = evaluate_semantic_alignment_contract()
    assert report.schema_version == SCHEMA_VERSION == "semantic_alignment_contract_v1"
    assert report.repeatable
    assert report.frozen_baseline.live_matches_freeze
    left = report.model_dump(mode="json")
    right = second.model_dump(mode="json")
    left.pop("generated_at")
    right.pop("generated_at")
    assert left == right
    source = inspect.getsource(inspect.getmodule(evaluate_semantic_alignment_contract))  # type: ignore[arg-type]
    assert "gemini" not in source.lower()
    assert "embedding" not in source.lower()
    json_path, md_path = write_artifacts(report, tmp_path)
    assert json_path.is_file() and md_path.is_file()
    text = format_summary(report)
    assert "not quality scores" in text
    assert SAFETY_PREFER_UNMATCHED in text
    assert SAFETY_NO_RECALL_TRADEOFF in text


def test_frozen_baseline_matches_task_183() -> None:
    gap = evaluate_source_alignment_gap()
    assert round(gap.architecture_coverage.overall_entity_alignment_rate or 0, 3) == round(
        FROZEN_BASELINE["architecture_entity_alignment_rate"], 3
    )
    assert round(gap.source_coverage.overall_entity_alignment_rate or 0, 3) == round(
        FROZEN_BASELINE["source_entity_alignment_rate"], 3
    )
    assert set(gap.gateway_matched) == set(FROZEN_BASELINE["matched_entities"])
    assert gap.property_totals.comparable_property_pairs == 6
    assert gap.property_totals.unknown_property_pairs == 10
    assert gap.drift_findings == 0
    report = evaluate_semantic_alignment_contract()
    assert report.frozen_baseline.architecture_aligned == "4/11 = 0.364"
    assert report.frozen_baseline.source_aligned == "4/13 = 0.308"


def test_alignment_levels_and_ambiguity_are_distinct() -> None:
    report = evaluate_semantic_alignment_contract()
    levels = [item.level for item in report.alignment_levels]
    assert levels == [
        "level_0_no_alignment",
        "level_1_exact_identity",
        "level_2_deterministic_semantic_identity",
        "level_3_contextual_semantic_alignment",
        "level_4_ambiguous_candidate",
        "level_5_unmatched",
    ]
    assert "Level 4 is not Level 5" in " ".join(item.rationale for item in report.evaluation_cases) or any(
        item.expected_alignment_level == "level_4_ambiguous_candidate" for item in report.evaluation_cases
    )
    amb = next(item for item in report.evaluation_cases if item.case_id == "C08_ambiguous_candidate")
    unmatched = next(item for item in report.evaluation_cases if item.case_id == "C09_unmatched_source")
    assert amb.expected_alignment_level != unmatched.expected_alignment_level
    assert amb.expected_ambiguity == "ambiguous"
    assert unmatched.expected_alignment_status == "unmatched"


def test_evidence_rule_and_drift_separation() -> None:
    report = evaluate_semantic_alignment_contract()
    required = report.evidence_contract.required_fields
    for field in (
        "architecture entity ID",
        "source entity ID",
        "alignment level",
        "alignment method",
        "supporting architecture evidence IDs",
        "supporting source evidence IDs",
        "rationale",
        "confidence",
        "ambiguity status",
    ):
        assert field in required
    assert "threat confidence" in report.evidence_contract.confidence_is_not
    assert "expected != observed" in report.evidence_contract.drift_requires
    assert "protocol word" in report.evidence_contract.flow_restriction
    assert all(item.value is None and item.status == "not_evaluated" for item in report.future_metrics)
    assert {item.name for item in report.future_metrics} >= {
        "alignment_precision",
        "alignment_recall",
        "ambiguity_preservation",
        "unmatched_precision",
        "drift_safety",
    }


def test_prohibited_inferences() -> None:
    report = evaluate_semantic_alignment_contract()
    inferences = {item.inference for item in report.prohibited_inferences}
    for text in (
        "SPI → DMA",
        "I2C → DMA",
        "JTAG → fault injection",
        "UART → fault injection",
        "MCU → root of trust",
        "firmware → secure boot",
        "crypto API → side-channel vulnerability",
        "strcpy → confirmed buffer overflow",
        "HTTPS → authenticated",
        "HTTPS → encrypted implementation",
        "socket → internet exposure",
        "network API → external exposure",
        "similar names → same entity when multiple candidates exist",
    ):
        assert text in inferences
    assert all(item.expected_drift == "none" for item in report.prohibited_inferences)


def test_gateway_and_dataset_cases() -> None:
    report = evaluate_semantic_alignment_contract()
    gateway = {item.case_id: item for item in report.gateway_gap_cases}
    assert gateway["G1_spi_i2c_flow_vs_interface"].expected_alignment_status == "representation_mismatch"
    assert gateway["G2_jtag_component_and_interface"].expected_alignment_status == "different_granularity"
    assert gateway["G3_source_only_dma"].expected_alignment_status == "unmatched"
    assert gateway["G4_source_only_http_https"].expected_alignment_status == "unmatched"
    assert gateway["G5_https_unknown_encryption"].expected_drift == "unknown_on_source"
    assert gateway["G6_https_encryption_contradiction"].expected_drift == "encryption"
    ids = {item.case_id for item in SEMANTIC_ALIGNMENT_CASES}
    assert len(SEMANTIC_ALIGNMENT_CASES) >= 12
    assert "C01_exact_identity" in ids
    assert "C05_contextual_interface" in ids
    assert "C06_flow_alignment" in ids
    assert "C08_ambiguous_candidate" in ids
    assert "C11_unknown_property" in ids
    assert "C12_explicit_contradiction" in ids
    assert all(item.solves == "not_claimed" for item in report.gap_mapping)


def test_182_still_agrees_with_unknown_and_contradiction_labels() -> None:
    _, unknown_findings = align_and_compare(*case_models("C"))
    assert unknown_findings == []
    _, contradict = align_and_compare(*case_models("D"))
    assert [item.property_name for item in contradict] == ["encryption"]


def test_research_answers_and_no_smarter_aligner() -> None:
    report = evaluate_semantic_alignment_contract()
    assert [item.question for item in report.research_answers] == ["RQ1", "RQ2", "RQ3", "RQ4", "RQ5"]
    source = inspect.getsource(inspect.getmodule(evaluate_semantic_alignment_contract))  # type: ignore[arg-type]
    assert "def align_canonical_models" not in source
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


def test_write_repo_artifacts() -> None:
    report = evaluate_semantic_alignment_contract()
    json_path, md_path = write_artifacts(report)
    assert json_path.name.startswith("semantic_alignment_contract_")
    assert md_path.name.endswith("_summary.md")
