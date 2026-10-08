from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from app.evaluation.final_mvp_demo import SCHEMA_VERSION, DemoReport, evaluate_final_mvp_demo, format_summary, write_artifacts
from app.evaluation.project_evaluation import evaluate_project_scenario


def test_final_mvp_demo(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        DemoReport(timestamp="x", extra_field="no")  # type: ignore[call-arg]
    first = evaluate_final_mvp_demo()
    second = evaluate_final_mvp_demo()
    assert first.schema_version == SCHEMA_VERSION
    assert first.repeatable
    left = first.model_dump(mode="json")
    right = second.model_dump(mode="json")
    left.pop("timestamp")
    right.pop("timestamp")
    assert left == right
    assert first.pass_fail_status == "PASS"
    assert first.production_semantics_changed is False
    assert first.secrets_absent is True
    assert first.deterministic_counts == (6, 4, 8, 15, 58, 58, 117, 117)
    assert all(item.passed for item in first.acceptance_checks)
    assert all(item.passed for item in first.provenance_checks)
    assert first.provenance_summary["complete"] is True
    assert first.drift_status["valid_binding_findings"] == 1
    assert first.drift_status["no_binding_findings"] == 0
    assert "winner" not in str(left).lower()
    text = format_summary(first)
    assert "Architecture → Canonical System Model" in text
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
