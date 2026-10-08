from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from app.evaluation.end_to_end_mvp_audit import (
    SCHEMA_VERSION,
    AuditReport,
    evaluate_end_to_end_mvp_audit,
    format_summary,
    write_artifacts,
)
from app.evaluation.project_evaluation import evaluate_project_scenario


def test_end_to_end_mvp_audit(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        AuditReport(timestamp="x", extra_field="no")  # type: ignore[call-arg]
    first = evaluate_end_to_end_mvp_audit()
    second = evaluate_end_to_end_mvp_audit()
    assert first.schema_version == SCHEMA_VERSION
    assert first.repeatable
    left = first.model_dump(mode="json")
    right = second.model_dump(mode="json")
    left.pop("timestamp")
    right.pop("timestamp")
    assert left == right
    assert all(item.passed for item in first.positive_cases)
    assert all(item.passed for item in first.negative_cases)
    assert all(item.passed for item in first.precedence_audit)
    assert all(item.passed for item in first.unknown_semantics)
    assert all(item.passed for item in first.provenance_audit)
    assert all(item.passed for item in first.persistence_audit)
    assert all(item.passed for item in first.frontend_audit)
    assert all(item.passed for item in first.safety_boundaries)
    assert first.gateway_audit["freeze_passed"]
    assert first.gateway_audit["drift"] == 0
    assert first.gateway_audit["l3_accepted"] == 0
    assert first.attack_model_isolation["freeze_passed"]
    assert first.critical_gap.outcome == "NO_CRITICAL_MVP_GAP_IDENTIFIED"
    assert first.critical_gap.smallest_next_task is None
    assert first.regression["api_consumes_identity_bindings"] is True
    assert "winner" not in str(left).lower()
    text = format_summary(first)
    assert "Independently auditable" in text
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
