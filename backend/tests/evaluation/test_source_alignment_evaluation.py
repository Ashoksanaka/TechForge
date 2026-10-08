from __future__ import annotations

import inspect
from pathlib import Path

from app.evaluation.project_evaluation import evaluate_project_scenario
from app.evaluation.source_alignment_evaluation import (
    SCHEMA_VERSION,
    evaluate_source_alignment,
    format_summary,
    write_artifacts,
)
from app.extraction.mermaid import parse_mermaid
from app.extraction.semantic import build_canonical_model
from app.extraction.source_code.canonical import build_source_code_canonical_model
from app.extraction.source_code.extractor import extract_source_tree
from app.security.drift.source_alignment import align_and_compare
from app.security.drift.source_cases import store, architecture_evidence, model, source_evidence

_PROBE = Path(__file__).resolve().parents[1] / "extraction" / "source_code" / "fixtures" / "embedded_probe"
_MERMAID = (
    Path(__file__).resolve().parents[2]
    / "app"
    / "evaluation"
    / "dataset"
    / "architectures"
    / "connected_sensor_gateway.mmd"
)


def test_evaluation_controlled_cases_and_repeatability(tmp_path: Path) -> None:
    report = evaluate_source_alignment()
    second = evaluate_source_alignment()
    assert report.schema_version == SCHEMA_VERSION
    assert report.controlled_passed
    assert report.repeatable
    assert report.evidence_integrity
    left = report.model_dump(mode="json")
    right = second.model_dump(mode="json")
    left.pop("generated_at")
    right.pop("generated_at")
    assert left == right
    json_path, md_path = write_artifacts(report, tmp_path)
    assert json_path.is_file()
    assert md_path.is_file()
    summary = format_summary(report)
    assert "not a vulnerability-detection score" in " ".join(report.notes)
    assert "controlled_passed=True" in summary
    source = inspect.getsource(inspect.getmodule(evaluate_source_alignment))  # type: ignore[arg-type]
    assert "gemini" not in source.lower()
    assert "nvidia" not in source.lower()


def test_gateway_alignment_is_not_identity_and_not_count_drift() -> None:
    arch = build_canonical_model(parse_mermaid(_MERMAID.read_text()), _MERMAID.name)
    source = build_source_code_canonical_model(extract_source_tree(_PROBE))
    alignment, findings = align_and_compare(arch, source)
    methods = {item.alignment_method.value for item in alignment.matches}
    assert "unmatched" not in methods
    matched_protocols = {
        next(iface.protocol for iface in arch.interfaces if iface.id == item.architecture_entity_id)
        for item in alignment.matches
        if item.kind.value == "interface"
    }
    assert {"MQTT", "UART", "JTAG"} <= matched_protocols
    assert any(item.kind.value == "datastore" for item in alignment.matches)
    assert alignment.unmatched_architecture
    assert alignment.unmatched_implementation
    blob = " ".join(item.reason.lower() for item in findings)
    assert "fault injection" not in blob
    assert "secure boot" not in blob
    assert "side-channel" not in blob
    assert all(item.property_name in {"protocol", "type", "authentication", "encryption", "exposure", "privilege_level"} for item in findings)
    report = evaluate_source_alignment()
    assert report.gateway.drift_count == len(findings)


def test_flash_unknown_encryption_and_absent_entities() -> None:
    intended = model(
        system_id="arch",
        evidence=[architecture_evidence()],
        data_stores=[store(store_id="arch_flash", name="Firmware Flash", evidence="e_arch")],
    )
    observed = model(
        system_id="src",
        evidence=[source_evidence()],
        data_stores=[store(store_id="src_flash", name="flash", evidence="e_src")],
    )
    alignment, findings = align_and_compare(intended, observed)
    assert findings == []
    assert alignment.matches[0].alignment_method.value == "storage_semantics"


def test_gateway_baseline_unchanged() -> None:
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
    report = evaluate_source_alignment()
    json_path, md_path = write_artifacts(report)
    assert json_path.name.startswith("source_alignment_")
    assert md_path.name.endswith("_summary.md")
    assert json_path.is_file()
    assert md_path.is_file()
