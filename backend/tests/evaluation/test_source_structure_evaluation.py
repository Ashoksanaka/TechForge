from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from app.evaluation.project_evaluation import evaluate_project_scenario
from app.evaluation.source_structure_evaluation import (
    SCHEMA_VERSION,
    SourceStructureReport,
    evaluate_source_structure,
    format_summary,
    write_artifacts,
)


def test_source_structure_report(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        SourceStructureReport(timestamp="x", extra_field="no")  # type: ignore[call-arg]
    first = evaluate_source_structure()
    second = evaluate_source_structure()
    assert first.schema_version == SCHEMA_VERSION
    assert first.repeatability
    assert first.canonical_projection_unchanged
    assert first.alignment_files_unchanged
    assert first.gateway_freeze.passed
    assert first.negative_controls.names_are_not_architecture_identity
    assert first.negative_controls.no_handler_identity
    left = first.model_dump(mode="json")
    right = second.model_dump(mode="json")
    left.pop("timestamp")
    right.pop("timestamp")
    assert left == right
    assert "winner" not in str(left).lower()
    text = format_summary(first)
    assert "not claimed to have improved" in text
    json_path, md_path = write_artifacts(first, tmp_path)
    assert json_path.is_file() and md_path.is_file()


def test_gateway_freeze() -> None:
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
