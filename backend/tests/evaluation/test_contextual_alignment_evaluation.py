from __future__ import annotations

import inspect
from pathlib import Path

import pytest
from pydantic import ValidationError

from app.evaluation.contextual_alignment_evaluation import (
    SCHEMA_VERSION,
    ContextualAlignmentEvaluation,
    evaluate_contextual_alignment,
    format_summary,
    write_artifacts,
)
from app.evaluation.project_evaluation import evaluate_project_scenario
from app.security.drift.source_alignment import align_canonical_models


def test_evaluation_repeatable_not_quality_score(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        ContextualAlignmentEvaluation(generated_at="x", extra_field="no")  # type: ignore[call-arg]
    report = evaluate_contextual_alignment()
    second = evaluate_contextual_alignment()
    assert report.schema_version == SCHEMA_VERSION
    assert report.repeatable
    assert report.negative_controls_passed
    left = report.model_dump(mode="json")
    right = second.model_dump(mode="json")
    left.pop("generated_at")
    right.pop("generated_at")
    assert left == right
    assert report.baseline.matched == 4
    assert report.baseline.drift_findings == 0
    source = inspect.getsource(inspect.getmodule(evaluate_contextual_alignment))  # type: ignore[arg-type]
    assert "gemini" not in source.lower()
    assert "embedding" not in source.lower()
    text = format_summary(report)
    assert "does not constitute general semantic alignment" in text
    json_path, md_path = write_artifacts(report, tmp_path)
    assert json_path.is_file() and md_path.is_file()


def test_level3_does_not_bind_out_of_scope_gateway_entities() -> None:
    report = evaluate_contextual_alignment()
    bound = {item.source_entity_id for item in report.newly_aligned}
    assert "src_iface_dma" not in bound
    assert "src_iface_proto_http" not in bound
    assert "src_iface_proto_https" not in bound
    assert "src_iface_gpio" not in bound
    assert "src_iface_mmio" not in bound
    assert report.contextual.drift_findings == 0


def test_182_baseline_still_available() -> None:
    from app.evaluation.source_alignment_evaluation import _embedded_probe, _gateway_architecture

    baseline = align_canonical_models(_gateway_architecture(), _embedded_probe())
    assert len(baseline.matches) == 4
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
    report = evaluate_contextual_alignment()
    json_path, md_path = write_artifacts(report)
    assert json_path.name.startswith("contextual_alignment_")
    assert md_path.name.endswith("_summary.md")
