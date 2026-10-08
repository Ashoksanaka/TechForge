from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from app.evaluation.identity_binding_project_integration import (
    SCHEMA_VERSION,
    IntegrationReport,
    evaluate_identity_binding_project_integration,
    format_summary,
    write_artifacts,
)
from app.evaluation.project_evaluation import evaluate_project_scenario


def test_identity_binding_project_integration(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        IntegrationReport(timestamp="x", extra_field="no")  # type: ignore[call-arg]
    first = evaluate_identity_binding_project_integration()
    second = evaluate_identity_binding_project_integration()
    assert first.schema_version == SCHEMA_VERSION
    assert first.repeatable
    left = first.model_dump(mode="json")
    right = second.model_dump(mode="json")
    left.pop("timestamp")
    right.pop("timestamp")
    assert left == right
    assert first.no_binding_control.passed
    assert first.valid_binding_case.passed
    assert all(item.passed for item in first.unresolved_cases)
    assert all(item.passed for item in first.ambiguous_cases)
    assert all(item.passed for item in first.conflicting_cases)
    assert all(item.passed for item in first.unknown_safety)
    assert first.provenance["complete"]
    assert first.attack_model_isolation["handler_same"]
    assert first.attack_model_isolation["gateway_same"]
    assert first.gateway_baseline["freeze_passed"]
    assert first.gateway_baseline["drift"] == 0
    assert first.gateway_baseline["l3_accepted"] == 0
    assert "winner" not in str(left).lower()
    text = format_summary(first)
    assert "real project workflow" in text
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
