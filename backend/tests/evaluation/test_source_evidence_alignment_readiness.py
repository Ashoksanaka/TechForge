from __future__ import annotations

import inspect
from pathlib import Path

import pytest
from pydantic import ValidationError

from app.evaluation.project_evaluation import evaluate_project_scenario
from app.evaluation.source_evidence_alignment_readiness import (
    SCHEMA_VERSION,
    ReadinessReport,
    evaluate_alignment_readiness,
    format_summary,
    write_artifacts,
)


def test_readiness_no_new_rule(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        ReadinessReport(timestamp="x", extra_field="no")  # type: ignore[call-arg]
    first = evaluate_alignment_readiness()
    second = evaluate_alignment_readiness()
    assert first.schema_version == SCHEMA_VERSION
    assert first.task == "1.88"
    assert first.repeatable
    left = first.model_dump(mode="json", by_alias=True)
    right = second.model_dump(mode="json", by_alias=True)
    left.pop("timestamp")
    right.pop("timestamp")
    assert left == right
    assert first.frozen_baseline.l1_l2_matches == ["MQTT", "JTAG", "UART", "Flash"]
    assert first.frozen_baseline.total_matches == 4
    assert first.frozen_baseline.drift_findings == 0
    assert first.frozen_baseline.l3_accepted_pairs == 0
    assert first.frozen_baseline.architecture_components == 6
    assert first.frozen_baseline.architecture_interfaces == 4
    assert first.frozen_baseline.architecture_flows == 8
    assert first.frozen_baseline.source_components == 1
    assert first.frozen_baseline.source_interfaces == 11
    assert first.recommendation.new_alignment_rule_justified is False
    dumped = first.recommendation.model_dump(mode="json", by_alias=True)
    assert dumped["or"] == "collect_more_evidence"
    assert "richer evidence is still insufficient for safe deterministic alignment" in first.recommendation.reason
    assert first.future_rule_candidates == []
    assert first.safety_audit.violations == 0
    assert all(item.safely_alignable is False for item in first.function_relationship_analysis)
    assert first.spi_i2c_analysis.existing_l3_rule_still_blocked is True
    assert first.network_protocol_analysis.https_treated_as_disabled is False
    assert first.network_protocol_analysis.encryption_inferred is False
    blob = str(left).lower()
    assert "winner" not in blob
    source = inspect.getsource(inspect.getmodule(evaluate_alignment_readiness))  # type: ignore[arg-type]
    assert "gemini" not in source.lower()
    text = format_summary(first)
    assert "new_alignment_rule_justified=False" in text
    json_path, md_path = write_artifacts(first, tmp_path)
    assert json_path.is_file() and md_path.is_file()
    assert not any(item.classification == "now_safely_alignable" for item in first.gap_analysis)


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
