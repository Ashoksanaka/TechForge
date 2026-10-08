from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from app.evaluation.identity_binding_drift_validation import (
    SCHEMA_VERSION,
    ValidationReport,
    evaluate_identity_binding_drift_validation,
    format_summary,
    write_artifacts,
)
from app.evaluation.project_evaluation import evaluate_project_scenario
from app.security.drift.source_alignment import align_canonical_models


def test_identity_binding_drift_validation(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        ValidationReport(timestamp="x", extra_field="no")  # type: ignore[call-arg]
    first = evaluate_identity_binding_drift_validation()
    second = evaluate_identity_binding_drift_validation()
    assert first.schema_version == SCHEMA_VERSION
    assert first.repeatable
    left = first.model_dump(mode="json")
    right = second.model_dump(mode="json")
    left.pop("timestamp")
    right.pop("timestamp")
    assert left == right
    by_id = {item.case_id: item for item in first.controlled_cases}
    assert by_id["A"].actual_findings == 1 and by_id["A"].passed
    assert by_id["B"].actual_findings == 0 and by_id["B"].passed
    assert by_id["C"].actual_findings == 0 and by_id["C"].passed
    assert by_id["D"].actual_findings == 1 and by_id["D"].passed
    assert by_id["E"].actual_findings == 0 and by_id["E"].passed
    assert by_id["F"].actual_findings == 0 and by_id["F"].passed
    assert by_id["G"].actual_findings == 0 and by_id["G"].passed
    assert "CONFLICTING_BINDING" in by_id["G"].binding_classifications
    assert all(item.passed for item in first.unknown_safety)
    assert all(item.passed and item.actual_findings == 0 for item in first.no_binding_controls)
    assert first.metrics.security_property_mutations == 0
    assert first.metrics.drift_findings_without_bindings == 0
    assert first.metrics.provenance_complete_findings == 2
    assert first.severity_confidence_audit["binding_confidence_copied_into_drift"] is False
    assert first.gateway_baseline["freeze_passed"]
    assert first.gateway_baseline["drift"] == 0
    assert first.gateway_baseline["l3_accepted"] == 0
    assert "identity_bindings" not in align_canonical_models.__code__.co_varnames
    assert "winner" not in str(left).lower()
    text = format_summary(first)
    assert "Can explicit bindings safely unlock" in text or "safely unlock drift" in text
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
