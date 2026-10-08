from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from app.evaluation.identity_binding_provenance import (
    SCHEMA_VERSION,
    ProvenanceReport,
    evaluate_identity_binding_provenance,
    format_summary,
    write_artifacts,
)
from app.evaluation.project_evaluation import evaluate_project_scenario


def test_identity_binding_provenance_report(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        ProvenanceReport(timestamp="x", extra_field="no")  # type: ignore[call-arg]
    first = evaluate_identity_binding_provenance()
    second = evaluate_identity_binding_provenance()
    assert first.schema_version == SCHEMA_VERSION
    assert first.repeatable
    left = first.model_dump(mode="json")
    right = second.model_dump(mode="json")
    left.pop("timestamp")
    right.pop("timestamp")
    assert left == right
    assert all(item.complete for item in first.binding_positive_cases)
    assert all(item.identity_binding_id is None for item in first.non_binding_drift_cases)
    assert all(item.finding_count == 0 for item in first.suppression_cases)
    assert first.provenance_completeness.provenance_gaps == 0
    assert first.confidence_isolation["binding_confidence_copied"] is False
    assert first.backward_compatibility["old_payload_loads"]
    assert first.gateway_baseline["freeze_passed"]
    assert first.gateway_baseline["drift"] == 0
    assert "winner" not in str(left).lower()
    text = format_summary(first)
    assert "IdentityBinding provenance" in text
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
