from __future__ import annotations

import inspect
from pathlib import Path

import pytest
from pydantic import ValidationError

from app.evaluation.implementation_artifact_gap import (
    SCHEMA_VERSION,
    ImplementationArtifactGapReport,
    evaluate_implementation_artifact_gap,
    format_summary,
    write_artifacts,
)
from app.evaluation.project_evaluation import evaluate_project_scenario
from app.extraction.configuration import ConfigurationArtifact


def test_artifact_gap_decision(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        ImplementationArtifactGapReport(timestamp="x", extra_field="no")  # type: ignore[call-arg]
    first = evaluate_implementation_artifact_gap()
    second = evaluate_implementation_artifact_gap()
    assert first.schema_version == SCHEMA_VERSION
    assert first.task == "1.91"
    assert first.repeatable
    left = first.model_dump(mode="json")
    right = second.model_dump(mode="json")
    left.pop("timestamp")
    right.pop("timestamp")
    assert left == right
    assert first.decision.outcome == "ARTIFACT_CONTRACT_GAP"
    assert first.frozen_matches == ["MQTT", "JTAG", "UART", "Flash"]
    assert first.configuration_path_assessment.parser_exists
    assert first.configuration_path_assessment.can_provide_component_ids
    assert first.configuration_path_assessment.can_provide_implementation_references is False
    assert "implementation_entity_id / implementation_ref" in first.configuration_path_assessment.missing
    assert ConfigurationArtifact.model_fields["components"]
    assert first.gateway_freeze_passed
    assert first.recommended_next_task
    assert "Extend ConfigurationArtifact" in first.recommended_next_task
    assert "winner" not in str(left).lower()
    source = inspect.getsource(inspect.getmodule(evaluate_implementation_artifact_gap))  # type: ignore[arg-type]
    assert "gemini" not in source.lower()
    text = format_summary(first)
    assert "ARTIFACT_CONTRACT_GAP" in text or first.decision.outcome in text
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
