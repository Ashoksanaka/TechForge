from __future__ import annotations

import inspect

import pytest
from pathlib import Path

from fastapi.testclient import TestClient

from app.api.services import project as project_service
from app.api.services.analysis import AnalysisError
from app.api.services.project import analyze_project
from app.extraction.configuration import (
    ConfigurationArtifact,
    ConfigurationInterface,
    build_configuration_model,
)
from app.main import app
from app.model.enums import SecurityStatus, SourceType

client = TestClient(app)

HTTPS = """flowchart LR
    App[HTTPS Application]
    Internet[Internet]
    App --> Internet
"""

HTTP = """flowchart LR
    App[HTTP Application]
    Internet[Internet]
    App --> Internet
"""

MQTT = """flowchart LR
    App[MQTT Service]
    Internet[Internet]
    App --> Internet
"""

ANALYZE_SIMPLE = """flowchart LR
A[Client]
B[HTTPS API]
A -->|HTTPS| B
"""

GATEWAY = Path("app/evaluation/dataset/architectures/connected_sensor_gateway.mmd").read_text()


def _http_config() -> ConfigurationArtifact:
    return ConfigurationArtifact(
        interfaces=[
            ConfigurationInterface(
                id="App__interface",
                protocol="HTTP",
                encrypted=SecurityStatus.disabled,
            )
        ]
    )


def _assert_populated(model) -> None:
    assert model.attack_surfaces
    assert model.threats
    assert model.attack_trees
    assert model.security_tests
    assert model.test_results


def test_analysis_only_does_not_run_drift() -> None:
    result = analyze_project(HTTPS)
    assert result.drift_enabled is False
    assert result.drift_finding_count == 0
    assert result.drift_findings == []
    assert result.analysis.system.name == "architecture.mmd"
    _assert_populated(result.analysis)


def test_observed_mermaid_enables_drift() -> None:
    result = analyze_project(HTTPS, observed_mermaid_text=HTTP)
    assert result.drift_enabled is True
    _assert_populated(result.analysis)


def test_observed_configuration_enables_drift() -> None:
    result = analyze_project(
        HTTPS,
        observed_configuration=_http_config(),
        observed_source_type=SourceType.configuration,
    )
    assert result.drift_enabled is True
    _assert_populated(result.analysis)


def test_https_vs_http_mermaid_two_findings() -> None:
    result = analyze_project(HTTPS, observed_mermaid_text=HTTP)
    names = sorted(item.property_name for item in result.drift_findings)
    assert names == ["encryption", "protocol"]
    assert result.drift_finding_count == 2
    _assert_populated(result.analysis)


def test_https_vs_http_configuration_two_findings() -> None:
    result = analyze_project(
        HTTPS,
        observed_configuration=_http_config(),
        observed_source_type=SourceType.configuration,
    )
    names = sorted(item.property_name for item in result.drift_findings)
    assert names == ["encryption", "protocol"]
    assert result.drift_finding_count == 2
    _assert_populated(result.analysis)


def test_matching_observed_has_zero_findings() -> None:
    result = analyze_project(HTTPS, observed_mermaid_text=HTTPS)
    assert result.drift_enabled is True
    assert result.drift_finding_count == 0
    _assert_populated(result.analysis)


def test_unknown_observed_property_has_zero_findings() -> None:
    result = analyze_project(MQTT, observed_mermaid_text=MQTT)
    assert result.drift_enabled is True
    assert result.drift_finding_count == 0
    _assert_populated(result.analysis)


def test_missing_observed_property_has_zero_findings() -> None:
    result = analyze_project(
        HTTPS,
        observed_configuration=ConfigurationArtifact(
            interfaces=[ConfigurationInterface(id="App__interface", protocol="HTTPS")]
        ),
        observed_source_type=SourceType.configuration,
    )
    assert result.drift_enabled is True
    assert result.drift_finding_count == 0


def test_both_observed_artifacts_rejected() -> None:
    with pytest.raises(AnalysisError) as exc_info:
        analyze_project(
            HTTPS,
            observed_mermaid_text=HTTP,
            observed_configuration=_http_config(),
            observed_source_type=SourceType.configuration,
        )
    assert exc_info.value.code == "conflicting_observed_artifacts"


def test_configuration_requires_configuration_source_type() -> None:
    with pytest.raises(AnalysisError) as exc_info:
        analyze_project(
            HTTPS,
            observed_configuration=_http_config(),
            observed_source_type=SourceType.source_code,
        )
    assert exc_info.value.code == "invalid_observed_source_type"


def test_architecture_source_type_for_observed_rejected() -> None:
    with pytest.raises(AnalysisError) as exc_info:
        analyze_project(
            HTTPS,
            observed_mermaid_text=HTTP,
            observed_source_type=SourceType.architecture,
        )
    assert exc_info.value.code == "invalid_observed_source_type"


def test_evidence_references_remain_intact() -> None:
    result = analyze_project(
        HTTPS,
        observed_configuration=_http_config(),
        observed_source_type=SourceType.configuration,
    )
    observed = build_configuration_model(_http_config(), artifact_name="observed.mmd")
    arch_ids = {item.id for item in result.analysis.evidence}
    impl_ids = {item.id for item in observed.evidence}
    assert result.drift_findings
    for finding in result.drift_findings:
        assert finding.architecture_evidence_id in arch_ids
        assert finding.implementation_evidence_id in impl_ids
    assert all(item.source_type is SourceType.architecture for item in result.analysis.evidence)


def test_repeated_execution_is_deterministic() -> None:
    first = analyze_project(HTTPS, observed_mermaid_text=HTTP)
    second = analyze_project(HTTPS, observed_mermaid_text=HTTP)
    assert first.model_dump() == second.model_dump()


def test_existing_analyze_and_drift_endpoints_unaffected() -> None:
    analyze = client.post("/api/analyze", json={"architecture": ANALYZE_SIMPLE, "artifact_name": "t.mmd"})
    assert analyze.status_code == 200
    assert "canonical_model" in analyze.json()
    drift = client.post(
        "/api/drift",
        json={"intended_text": HTTPS, "observed_text": HTTP},
    )
    assert drift.status_code == 200
    assert drift.json()["finding_count"] == 2


def test_module_does_not_import_live_clients() -> None:
    source = inspect.getsource(project_service)
    assert "gemini" not in source.lower()
    assert "nvidia" not in source.lower()
    assert "httpx" not in source.lower()


def test_input_configuration_is_not_mutated() -> None:
    artifact = _http_config()
    before = artifact.model_dump()
    analyze_project(
        HTTPS,
        observed_configuration=artifact,
        observed_source_type=SourceType.configuration,
    )
    assert artifact.model_dump() == before


def test_gateway_matches_analyze_with_validation() -> None:
    result = analyze_project(GATEWAY, intended_artifact_name="connected_sensor_gateway.mmd")
    response = client.post(
        "/api/analyze",
        json={
            "architecture": GATEWAY,
            "artifact_name": "connected_sensor_gateway.mmd",
            "run_validation": True,
        },
    )
    assert response.status_code == 200
    body = response.json()
    model = result.analysis
    assert len(model.components) == len(body["canonical_model"]["components"])
    assert len(model.interfaces) == len(body["canonical_model"]["interfaces"])
    assert len(model.attack_surfaces) == len(body["attack_surfaces"]) == 15
    assert len(model.threats) == len(body["threats"]) == 58
    assert len(model.attack_trees) == len(body["attack_trees"]) == 58
    assert len(model.security_tests) == len(body["security_tests"]) == 117
    assert len(model.test_results) == len(body["test_results"])
    assert model.test_results
    assert result.drift_enabled is False
    assert result.ai_enabled is False


def test_run_ai_false_matches_default_fingerprint() -> None:
    first = analyze_project(GATEWAY, intended_artifact_name="connected_sensor_gateway.mmd")
    second = analyze_project(GATEWAY, intended_artifact_name="connected_sensor_gateway.mmd", run_ai=False)
    from app.evaluation.kimi_run import fingerprint

    assert fingerprint(first.analysis) == fingerprint(second.analysis)
    assert first.ai_enabled is False
    assert second.ai_proposals is None
