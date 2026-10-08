from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from app.evaluation.identity_binding_alignment import (
    SCHEMA_VERSION,
    AlignmentReport,
    evaluate_identity_binding_alignment,
    format_summary,
    write_artifacts,
)
from app.evaluation.project_evaluation import evaluate_project_scenario


def test_identity_binding_alignment_report(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        AlignmentReport(timestamp="x", extra_field="no")  # type: ignore[call-arg]
    first = evaluate_identity_binding_alignment()
    second = evaluate_identity_binding_alignment()
    assert first.schema_version == SCHEMA_VERSION
    assert first.repeatable
    left = first.model_dump(mode="json")
    right = second.model_dump(mode="json")
    left.pop("timestamp")
    right.pop("timestamp")
    assert left == right
    assert first.gateway_comparison.freeze_passed
    assert first.gateway_comparison.inferred_alignment == []
    assert first.metrics.security_property_mutations == 0
    assert any(item.classification == "ACCEPTED_EXPLICIT_BINDING" for item in first.accepted_bindings)
    assert any(item.classification == "AMBIGUOUS_BINDING" for item in first.ambiguous_bindings)
    assert any(item.classification == "UNRESOLVED_ENTITY" for item in first.unresolved_bindings)
    assert any(item.classification == "CONFLICTING_BINDING" for item in first.conflicting_bindings)
    assert any(item.classification == "CORROBORATING_BINDING" for item in first.corroborating_bindings)
    assert "winner" not in str(left).lower()
    text = format_summary(first)
    assert "ZERO inferred alignment" in text
    assert "Existing deterministic alignment" in text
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
