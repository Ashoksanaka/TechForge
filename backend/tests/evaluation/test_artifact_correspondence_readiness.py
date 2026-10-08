from __future__ import annotations

import inspect
from pathlib import Path

import pytest
from pydantic import ValidationError

from app.evaluation.artifact_correspondence_readiness import (
    SCHEMA_VERSION,
    CorrespondenceReport,
    evaluate_artifact_correspondence,
    format_summary,
    write_artifacts,
)
from app.evaluation.project_evaluation import evaluate_project_scenario


def test_no_new_correspondence(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        CorrespondenceReport(timestamp="x", extra_field="no")  # type: ignore[call-arg]
    first = evaluate_artifact_correspondence()
    second = evaluate_artifact_correspondence()
    assert first.schema_version == SCHEMA_VERSION
    assert first.task == "1.90"
    assert first.repeatable
    left = first.model_dump(mode="json")
    right = second.model_dump(mode="json")
    left.pop("timestamp")
    right.pop("timestamp")
    assert left == right
    assert first.frozen_baseline.l1_l2_matches == ["MQTT", "JTAG", "UART", "Flash"]
    assert first.frozen_baseline.total_matches == 4
    assert first.frozen_baseline.l3_accepted_pairs == 0
    assert first.frozen_baseline.drift_findings == 0
    assert first.decision.outcome == "NO_NEW_CORRESPONDENCE"
    assert first.decision.rule_name is None
    assert all(item.new_safe_correspondence is False for item in first.correspondence_candidates)
    assert first.safety_audit.violations == 0
    assert first.regression.gateway_passed
    assert first.regression.alignment_files_unchanged
    assert "winner" not in str(left).lower()
    source = inspect.getsource(inspect.getmodule(evaluate_artifact_correspondence))  # type: ignore[arg-type]
    assert "gemini" not in source.lower()
    text = format_summary(first)
    assert "No. No discarded explicit unique relationship was found." in text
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
