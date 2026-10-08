from __future__ import annotations

import inspect
from pathlib import Path

import pytest
from pydantic import ValidationError

from app.evaluation.contextual_alignment_value import (
    SCHEMA_VERSION,
    ContextualAlignmentValueReport,
    evaluate_contextual_alignment_value,
    format_summary,
    write_artifacts,
)
from app.evaluation.project_evaluation import evaluate_project_scenario


def test_value_report_repeatable_zero_gateway_l3(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        ContextualAlignmentValueReport(generated_at="x", extra_field="no")  # type: ignore[call-arg]
    report = evaluate_contextual_alignment_value()
    second = evaluate_contextual_alignment_value()
    assert report.schema_version == SCHEMA_VERSION == "contextual_alignment_value_v1"
    assert report.repeatable
    left = report.model_dump(mode="json")
    right = second.model_dump(mode="json")
    left.pop("generated_at")
    right.pop("generated_at")
    left.pop("timestamp")
    right.pop("timestamp")
    assert left == right
    assert report.task_185_result.real_gateway_gained_pairs == 0
    assert report.task_185_result.l3_accepted_pairs == 0
    assert report.task_185_result.match_count_delta == 0
    assert report.recommendation.expansion_justified is False
    assert report.recommendation.recommended_next_direction == "collect_richer_source_evidence_first"
    assert report.recommendation.safety_violations == 0
    assert report.recommendation.controlled_cases_correct == report.recommendation.controlled_cases_total
    assert all(item.outcome.startswith("correctly_") for item in report.controlled_case_results)
    dumped = str(left).lower()
    assert "winner" not in dumped
    source = inspect.getsource(inspect.getmodule(evaluate_contextual_alignment_value))  # type: ignore[arg-type]
    assert "gemini" not in source.lower()
    text = format_summary(report)
    assert "accepted 0 new Level-3 pairs" in text
    assert "expansion_justified=False" in text
    json_path, md_path = write_artifacts(report, tmp_path)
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


def test_write_repo_artifacts() -> None:
    report = evaluate_contextual_alignment_value()
    json_path, md_path = write_artifacts(report)
    assert json_path.name.startswith("contextual_alignment_value_")
    assert md_path.name.endswith("_summary.md")
