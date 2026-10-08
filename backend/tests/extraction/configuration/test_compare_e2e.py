from app.extraction.configuration import ConfigurationArtifact, ConfigurationInterface, build_configuration_model
from app.extraction.mermaid import parse_mermaid
from app.extraction.semantic import build_canonical_model
from app.model.enums import SourceType
from app.security.drift import compare_drift

INTENDED = """flowchart LR
    App[HTTPS Application]
    Internet[Internet]
    App --> Internet
"""


def test_https_architecture_vs_http_configuration() -> None:
    intended = build_canonical_model(parse_mermaid(INTENDED), "architecture.mmd")
    observed = build_configuration_model(
        ConfigurationArtifact(
            interfaces=[
                ConfigurationInterface(
                    id="App__interface",
                    protocol="HTTP",
                    encrypted="disabled",
                )
            ]
        )
    )
    findings = compare_drift(intended, observed)
    assert [item.property_name for item in findings] == ["encryption", "protocol"]
    by_name = {item.property_name: item for item in findings}
    assert by_name["protocol"].expected == "HTTPS"
    assert by_name["protocol"].observed == "HTTP"
    assert by_name["encryption"].expected == "enabled"
    assert by_name["encryption"].observed == "disabled"
    arch_ids = {item.id for item in intended.evidence}
    cfg_ids = {item.id for item in observed.evidence}
    assert all(item.source_type is SourceType.architecture for item in intended.evidence)
    assert all(item.source_type is SourceType.configuration for item in observed.evidence)
    for item in findings:
        assert item.architecture_evidence_id in arch_ids
        assert item.implementation_evidence_id in cfg_ids
        assert item.entity_id == "App__interface"
