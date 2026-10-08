from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from app.evaluation.identity_binding_mvp_boundary_audit import (
    SCHEMA_VERSION,
    BoundaryReport,
    evaluate_identity_binding_mvp_boundary_audit,
    format_summary,
    write_artifacts,
)
from app.evaluation.project_evaluation import evaluate_project_scenario


def test_identity_binding_mvp_boundary_audit(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        BoundaryReport(timestamp="x", extra_field="no")  # type: ignore[call-arg]
    first = evaluate_identity_binding_mvp_boundary_audit()
    second = evaluate_identity_binding_mvp_boundary_audit()
    assert first.schema_version == SCHEMA_VERSION
    assert first.repeatable
    left = first.model_dump(mode="json")
    right = second.model_dump(mode="json")
    left.pop("timestamp")
    right.pop("timestamp")
    assert left == right
    for field in (
        "end_to_end_provenance",
        "api_contract",
        "binding_isolation",
        "alignment_precedence",
        "unknown_safety",
        "attack_model_isolation",
        "repeatability",
    ):
        assert getattr(first, field) == "PASS"
    assert first.implementation_decision == "NO_NEW_IMPLEMENTATION_REQUIRED"
    assert first.another_implementation_task_justified is False
    assert first.gateway_baseline["freeze_passed"]
    assert first.gateway_baseline["drift"] == 0
    assert first.gateway_baseline["l3_accepted"] == 0
    assert first.gateway_baseline["l1_l2"] == ["Flash", "JTAG", "MQTT", "UART"]
    assert "winner" not in str(left).lower()
    text = format_summary(first)
    assert "MVP boundary audit" in text
    assert "NO_NEW_IMPLEMENTATION_REQUIRED" in text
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
