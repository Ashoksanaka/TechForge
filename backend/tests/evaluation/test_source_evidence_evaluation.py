from __future__ import annotations

from pathlib import Path

from pydantic import ValidationError
import pytest

from app.evaluation.project_evaluation import evaluate_project_scenario
from app.evaluation.source_evidence_evaluation import (
    SCHEMA_VERSION,
    SourceEvidenceReport,
    evaluate_source_evidence,
    format_summary,
    write_artifacts,
)


def test_source_evidence_report_repeatable(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        SourceEvidenceReport(timestamp="x", extra_field="no")  # type: ignore[call-arg]
    first = evaluate_source_evidence()
    second = evaluate_source_evidence()
    assert first.schema_version == SCHEMA_VERSION
    assert first.repeatability
    assert first.security_inference_audit.passed
    assert first.gateway_freeze.passed
    left = first.model_dump(mode="json")
    right = second.model_dump(mode="json")
    left.pop("timestamp")
    right.pop("timestamp")
    assert left == right
    topics = {item.topic for item in first.containment}
    assert {"MQTT", "SPI", "I2C", "JTAG", "UART", "flash/firmware", "DMA", "MMIO", "calls"} <= topics
    mqtt = next(item for item in first.containment if item.topic == "MQTT")
    assert "handle_request" in mqtt.functions or "mqtt_publish" in mqtt.functions
    text = format_summary(first)
    assert "No alignment logic was changed." in text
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
