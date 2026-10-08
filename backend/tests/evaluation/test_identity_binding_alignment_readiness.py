from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from app.evaluation.identity_binding_alignment_readiness import (
    SCHEMA_VERSION,
    ReadinessReport,
    classify_identity_binding,
    entity_ids,
    evaluate_identity_binding_alignment_readiness,
    format_summary,
    write_artifacts,
)
from app.evaluation.project_evaluation import evaluate_project_scenario
from app.evaluation.source_alignment_evaluation import _embedded_probe, _gateway_architecture
from app.extraction.configuration import IdentityBinding
from app.extraction.source_code.extractor import extract_source_tree
from app.security.drift.source_alignment import align_and_compare

_PROBE = Path(__file__).resolve().parents[1] / "extraction" / "source_code" / "fixtures" / "embedded_probe"


def test_without_binding_handler_unmatched() -> None:
    alignment, _ = align_and_compare(_gateway_architecture(), _embedded_probe())
    assert not any(item.architecture_entity_id == "Handler" and item.implementation_entity_id for item in alignment.matches)
    assert any(item.architecture_entity_id == "Handler" for item in alignment.unmatched_architecture)


def test_with_explicit_binding_is_candidate_not_name_match() -> None:
    ir = extract_source_tree(_PROBE)
    handle = next(item.id for item in ir.functions if item.name == "handle_request")
    arch_ids = entity_ids(_gateway_architecture())
    impl_ids = entity_ids(_embedded_probe(), ir)
    binding = IdentityBinding(
        architecture_entity_id="Handler",
        implementation_entity_id=handle,
        implementation_kind="function",
    )
    assert classify_identity_binding(binding, arch_ids, impl_ids, [binding]) == "VALID_EXPLICIT_BINDING"
    named = IdentityBinding(architecture_entity_id="Handler", implementation_entity_id="handle_request", implementation_kind="function")
    # name token is in IR names set; uniqueness still requires the explicit record, which this is.
    # Without a binding record, production alignment does not match. The classifier only runs on explicit bindings.
    alignment, _ = align_and_compare(_gateway_architecture(), _embedded_probe())
    assert not any(item.implementation_entity_id == handle for item in alignment.matches)


def test_cardinality_is_ambiguous_for_alignment() -> None:
    ir = extract_source_tree(_PROBE)
    handle = next(item.id for item in ir.functions if item.name == "handle_request")
    firmware = next(item.id for item in ir.functions if item.name == "firmware_update")
    arch_ids = entity_ids(_gateway_architecture())
    impl_ids = entity_ids(_embedded_probe(), ir)
    left = IdentityBinding(architecture_entity_id="Handler", implementation_entity_id=handle, implementation_kind="function")
    right = IdentityBinding(architecture_entity_id="Handler", implementation_entity_id=firmware, implementation_kind="function")
    assert classify_identity_binding(left, arch_ids, impl_ids, [left, right]) == "AMBIGUOUS_BINDING"


def test_readiness_report(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        ReadinessReport(timestamp="x", extra_field="no")  # type: ignore[call-arg]
    first = evaluate_identity_binding_alignment_readiness()
    second = evaluate_identity_binding_alignment_readiness()
    assert first.schema_version == SCHEMA_VERSION
    assert first.decision.outcome == "SAFE_ALIGNMENT_INPUT"
    assert first.recommended_next_task == "Implement IdentityBinding as an explicit alignment input."
    assert first.repeatable
    left = first.model_dump(mode="json")
    right = second.model_dump(mode="json")
    left.pop("timestamp")
    right.pop("timestamp")
    assert left == right
    handler = next(item for item in first.alignment_safety_experiment if item.pair.startswith("Handler"))
    assert handler.without_binding_matched is False
    assert handler.with_binding_candidate is True
    assert handler.production_alignment_unchanged is True
    assert first.safety_audit.violations == 0
    assert first.gateway_freeze_passed
    assert "winner" not in str(left).lower()
    text = format_summary(first)
    assert "SAFE_ALIGNMENT_INPUT" in text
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
