from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from app.evaluation.project_evaluation import evaluate_project_scenario
from app.evaluation.techgium_submission_readiness import (
    SCHEMA_VERSION,
    SubmissionReadiness,
    evaluate_submission_readiness,
    format_summary,
    write_artifacts,
)


def test_submission_readiness_audit(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        SubmissionReadiness(  # type: ignore[call-arg]
            timestamp="x",
            freeze_match=True,
            problem_alignment=[],
            differentiators=[],
            supported_claims=[],
            unsupported_claims=[],
            demo_assessment={},
            evaluation_credibility={},
            limitations=[],
            reproducibility={},
            documentation_gaps=[],
            checklist=[],
            overall_readiness="SUBMISSION_READY",
            recommended_next_actions=[],
            critical_implementation_gap="NO_CRITICAL_IMPLEMENTATION_GAP",
            production_semantics_changed=False,
            secrets_absent=True,
            repeatable=True,
            extra_field="no",
        )
    first = evaluate_submission_readiness()
    second = evaluate_submission_readiness()
    assert first.schema_version == SCHEMA_VERSION
    assert first.repeatable
    left = first.model_dump(mode="json")
    right = second.model_dump(mode="json")
    left.pop("timestamp")
    right.pop("timestamp")
    assert left == right
    assert first.production_semantics_changed is False
    assert first.secrets_absent is True
    assert first.freeze_match is True
    assert first.critical_implementation_gap == "NO_CRITICAL_IMPLEMENTATION_GAP"
    assert first.overall_readiness in {
        "SUBMISSION_READY",
        "SUBMISSION_READY_WITH_MINOR_DOCUMENTATION_WORK",
        "NOT_READY",
    }
    assert first.overall_readiness == "SUBMISSION_READY_WITH_MINOR_DOCUMENTATION_WORK"
    assert first.reproducibility["requires_live_api"] is False
    statuses = {item.claim: item.status for item in first.unsupported_claims}
    assert statuses["AI automatically finds vulnerabilities"] == "NOT_SUPPORTED"
    assert statuses["the system performs vulnerability detection"] == "NOT_SUPPORTED"
    assert statuses["zero drift means secure"] == "NOT_SUPPORTED"
    assert statuses["TROPIC improves production accuracy"] == "NOT_SUPPORTED"
    assert any(item.topic == "AI assistance" and item.status == "PARTIALLY_SUPPORTED" for item in first.problem_alignment)
    assert any(item.item == "documentation" and item.status == "NEEDS_MINOR_EDIT" for item in first.checklist)
    assert all(item.status in {"READY", "NEEDS_MINOR_EDIT", "NOT_READY"} for item in first.checklist)
    text = format_summary(first)
    dump = (text + str(left)).lower()
    assert "winner" not in dump
    assert "revolutionary" not in dump
    assert "state-of-the-art" not in dump
    assert "NO_CRITICAL_IMPLEMENTATION_GAP" in text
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
