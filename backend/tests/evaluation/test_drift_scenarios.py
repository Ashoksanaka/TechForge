from __future__ import annotations

import inspect

from app.evaluation import drift_scenarios as drift_scenarios_module
from app.evaluation.drift_scenarios import get_drift_scenario, list_drift_scenarios, run_drift_scenario
from app.model.enums import SourceType


def test_firmware_update_protection() -> None:
    result = run_drift_scenario("firmware_update_protection")
    assert result.passed
    assert result.finding_count == 2
    assert sorted(result.finding_properties) == ["encryption", "protocol"]
    assert result.evidence_valid is True
    assert result.reasons_valid is True


def test_debug_interface_exposure() -> None:
    result = run_drift_scenario("debug_interface_exposure")
    assert result.passed
    assert result.finding_count == 1
    assert result.finding_properties == ["exposure"]


def test_privileged_component() -> None:
    result = run_drift_scenario("privileged_component")
    assert result.passed
    assert result.finding_count == 1
    assert result.finding_properties == ["privilege_level"]


def test_sensitive_storage_encryption() -> None:
    result = run_drift_scenario("sensitive_storage_encryption")
    assert result.unsupported is False
    assert result.passed
    assert result.finding_count == 1
    assert result.finding_properties == ["encryption"]


def test_firmware_authentication() -> None:
    result = run_drift_scenario("firmware_authentication")
    assert result.unsupported is False
    assert result.passed
    assert result.finding_count == 1
    assert result.finding_properties == ["authentication"]


def test_matching_known_properties() -> None:
    result = run_drift_scenario("matching_known_properties")
    assert result.passed
    assert result.finding_count == 0


def test_intended_unknown_encryption() -> None:
    result = run_drift_scenario("intended_unknown_encryption")
    assert result.passed
    assert result.finding_count == 0


def test_observed_unknown_encryption() -> None:
    result = run_drift_scenario("observed_unknown_encryption")
    assert result.passed
    assert result.finding_count == 0


def test_missing_observed_encryption() -> None:
    result = run_drift_scenario("missing_observed_encryption")
    assert result.passed
    assert result.finding_count == 0


def test_unmatched_entity_ids() -> None:
    result = run_drift_scenario("unmatched_entity_ids")
    assert result.passed
    assert result.finding_count == 0


def test_repeatability() -> None:
    first = run_drift_scenario("firmware_update_protection")
    second = run_drift_scenario("firmware_update_protection")
    assert first.model_dump() == second.model_dump()


def test_intended_mermaid_is_not_mutated() -> None:
    scenario = get_drift_scenario("firmware_update_protection")
    before = scenario.intended_mermaid
    config = scenario.observed_configuration.model_dump()
    run_drift_scenario(scenario)
    assert scenario.intended_mermaid == before
    assert scenario.observed_configuration.model_dump() == config


def test_list_includes_supported_and_unsupported() -> None:
    ids = {item.scenario_id for item in list_drift_scenarios()}
    assert "firmware_update_protection" in ids
    assert "sensitive_storage_encryption" in ids
    assert "firmware_authentication" in ids


def test_module_does_not_import_providers() -> None:
    source = inspect.getsource(drift_scenarios_module)
    assert "gemini" not in source.lower()
    assert "nvidia" not in source.lower()
    assert "httpx" not in source.lower()


def test_catalog_source_types_for_firmware() -> None:
    from app.extraction.configuration import build_configuration_model
    from app.extraction.mermaid import parse_mermaid
    from app.extraction.semantic import build_canonical_model
    from app.security.drift import compare_drift

    spec = get_drift_scenario("firmware_update_protection")
    intended = build_canonical_model(parse_mermaid(spec.intended_mermaid), "architecture.mmd")
    observed = build_configuration_model(spec.observed_configuration)
    findings = compare_drift(intended, observed)
    arch = {item.id: item for item in intended.evidence}
    impl = {item.id: item for item in observed.evidence}
    assert findings
    for item in findings:
        assert arch[item.architecture_evidence_id].source_type is SourceType.architecture
        assert impl[item.implementation_evidence_id].source_type is SourceType.configuration
        assert item.property_name in item.reason
        assert item.expected in item.reason
        assert item.observed in item.reason
