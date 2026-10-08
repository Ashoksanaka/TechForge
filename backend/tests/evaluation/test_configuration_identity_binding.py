from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from app.evaluation.configuration_identity_binding import (
    SCHEMA_VERSION,
    CorrespondenceReport,
    evaluate_configuration_identity_binding,
    format_summary,
    write_artifacts,
)
from app.evaluation.project_evaluation import evaluate_project_scenario


def test_identity_binding_evaluation(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        CorrespondenceReport(timestamp="x", extra_field="no")  # type: ignore[call-arg]
    first = evaluate_configuration_identity_binding()
    second = evaluate_configuration_identity_binding()
    assert first.schema_version == SCHEMA_VERSION
    assert first.repeatable
    left = first.model_dump(mode="json")
    right = second.model_dump(mode="json")
    left.pop("timestamp")
    right.pop("timestamp")
    assert left == right
    assert first.backward_compatibility
    assert first.determinism
    assert first.alignment_unchanged
    assert first.gateway_freeze_passed
    assert all(item.passed for item in first.negative_controls)
    assert "winner" not in str(left).lower()
    text = format_summary(first)
    assert "alignment logic was not changed" in text.lower() or "alignment_unchanged=True" in text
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
