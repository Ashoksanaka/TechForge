from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from app.evaluation.final_technical_evaluation import (
    SCHEMA_VERSION,
    TechnicalEvaluation,
    evaluate_final_technical_evaluation,
    format_summary,
    write_artifacts,
)
from app.evaluation.project_evaluation import evaluate_project_scenario


def test_final_technical_evaluation(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        TechnicalEvaluation(timestamp="x", extra_field="no")  # type: ignore[call-arg]
    first = evaluate_final_technical_evaluation()
    second = evaluate_final_technical_evaluation()
    assert first.schema_version == SCHEMA_VERSION
    assert first.repeatable
    left = first.model_dump(mode="json")
    right = second.model_dump(mode="json")
    left.pop("timestamp")
    right.pop("timestamp")
    assert left == right
    assert first.production_semantics_changed is False
    assert first.deterministic_baseline["current_match"] is True
    assert first.deterministic_baseline["candidate_threats"] == 58
    if first.correspondence["l3_real_fixture"] is not None:
        assert first.correspondence["l3_real_fixture"] == 0
    if first.correspondence["source_drift"] is not None:
        assert first.correspondence["source_drift"] == 0
    assert first.drift_detection["not_a_vulnerability"] is True
    assert first.ai_evaluation["final_demo_depends_on_live"] is False
    statuses = {item.claim: item.status for item in first.claim_evidence_matrix}
    assert statuses["the system detects vulnerabilities automatically"] == "NOT_SUPPORTED"
    assert all(item.status in {"SUPPORTED", "PARTIALLY_SUPPORTED", "NOT_SUPPORTED", "NOT_EVALUATED"} for item in first.claim_evidence_matrix)
    demo_item = next(item for item in first.inventory if item.family == "mvp_demo")
    assert demo_item.status in {"available", "unavailable"}
    if demo_item.status == "available":
        assert first.drift_detection["valid_binding_findings"] == 1
        assert first.drift_detection["without_binding"] == 0
    text = format_summary(first)
    assert "What is demonstrated" in text
    assert "What remains future work" in text
    assert "revolutionary" not in text.lower()
    assert "state-of-the-art" not in text.lower()
    assert "winner" not in text.lower()
    dump = str(left).lower()
    assert "winner" not in dump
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
