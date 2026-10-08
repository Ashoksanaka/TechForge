"""Deterministic embedded-system drift regression scenarios.

Intended models are built from Mermaid (architecture evidence). Observed models
are built from the explicit configuration schema. compare_drift is not modified.

Architecture authentication and datastore encryption are declared with the
closed Mermaid classes `:::auth_required` and `:::encryption_required`.
Unannotated diagrams still leave those fields unknown.
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from app.extraction.configuration import (
    ConfigurationArtifact,
    ConfigurationComponent,
    ConfigurationDataStore,
    ConfigurationInterface,
    build_configuration_model,
)
from app.extraction.mermaid import parse_mermaid
from app.extraction.semantic import build_canonical_model
from app.model.enums import ExposureLevel, PrivilegeLevel, SecurityStatus, SourceType
from app.security.drift import compare_drift

_ARCH_TYPES = {SourceType.architecture}
_IMPL_TYPES = {SourceType.configuration, SourceType.source_code}

_HTTPS = """flowchart LR
    Upd[HTTPS Firmware Update]
"""

_HTTPS_AUTH = """flowchart LR
    Upd[HTTPS Firmware Update]:::auth_required
"""

_MQTT = """flowchart LR
    Upd[MQTT Firmware Update]
"""

_FLASH_ENC = """flowchart LR
    Flash[(Firmware Flash)]:::encryption_required
"""

_JTAG = """flowchart LR
    JTAG[Physical JTAG Debug]
"""

_PRIV = """flowchart LR
    Svc[Application Service]
"""


class DriftScenario(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scenario_id: str = Field(min_length=1)
    description: str
    intended_mermaid: str = ""
    observed_configuration: ConfigurationArtifact = Field(default_factory=ConfigurationArtifact)
    expected_finding_properties: list[str] = Field(default_factory=list)
    expected_finding_count: int = 0
    supported: bool = True
    unsupported_reason: str = ""


class DriftScenarioResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scenario_id: str
    passed: bool
    finding_count: int | None = None
    expected_finding_count: int | None = None
    finding_properties: list[str] = Field(default_factory=list)
    expected_properties: list[str] = Field(default_factory=list)
    evidence_valid: bool | None = None
    reasons_valid: bool | None = None
    unsupported: bool = False
    unsupported_reason: str = ""


def list_drift_scenarios() -> list[DriftScenario]:
    return list(_SCENARIOS.values())


def get_drift_scenario(scenario_id: str) -> DriftScenario:
    if scenario_id not in _SCENARIOS:
        known = ", ".join(sorted(_SCENARIOS))
        raise KeyError(f"Unknown drift scenario {scenario_id!r}. Known: {known}")
    return _SCENARIOS[scenario_id]


def run_drift_scenario(scenario: DriftScenario | str) -> DriftScenarioResult:
    spec = get_drift_scenario(scenario) if isinstance(scenario, str) else scenario
    if not spec.supported:
        return DriftScenarioResult(
            scenario_id=spec.scenario_id,
            passed=True,
            expected_finding_count=spec.expected_finding_count,
            expected_properties=list(spec.expected_finding_properties),
            unsupported=True,
            unsupported_reason=spec.unsupported_reason,
        )
    intended = build_canonical_model(parse_mermaid(spec.intended_mermaid), "architecture.mmd")
    observed = build_configuration_model(
        spec.observed_configuration.model_copy(deep=True),
        artifact_name="observed.json",
    )
    findings = compare_drift(intended, observed)
    properties = [item.property_name for item in findings]
    expected = list(spec.expected_finding_properties)
    intended_catalog = {item.id: item for item in intended.evidence}
    observed_catalog = {item.id: item for item in observed.evidence}
    evidence_valid = all(
        _architecture_ok(item.architecture_evidence_id, intended_catalog)
        and _implementation_ok(item.implementation_evidence_id, observed_catalog)
        for item in findings
    )
    reasons_valid = all(
        item.property_name in item.reason and item.expected in item.reason and item.observed in item.reason
        for item in findings
    )
    count_ok = len(findings) == spec.expected_finding_count
    props_ok = properties == expected or sorted(properties) == sorted(expected)
    if spec.expected_finding_count == 0:
        evidence_valid = True
        reasons_valid = True
        props_ok = properties == []
    passed = count_ok and props_ok and bool(evidence_valid) and bool(reasons_valid)
    return DriftScenarioResult(
        scenario_id=spec.scenario_id,
        passed=passed,
        finding_count=len(findings),
        expected_finding_count=spec.expected_finding_count,
        finding_properties=properties,
        expected_properties=expected,
        evidence_valid=evidence_valid,
        reasons_valid=reasons_valid,
        unsupported=False,
    )


def _architecture_ok(evidence_id: str, catalog: dict) -> bool:
    item = catalog.get(evidence_id)
    return item is not None and item.source_type in _ARCH_TYPES


def _implementation_ok(evidence_id: str, catalog: dict) -> bool:
    item = catalog.get(evidence_id)
    return item is not None and item.source_type in _IMPL_TYPES


def _iface(**kwargs) -> ConfigurationArtifact:
    return ConfigurationArtifact(interfaces=[ConfigurationInterface(**kwargs)])


def _store(**kwargs) -> ConfigurationArtifact:
    return ConfigurationArtifact(datastores=[ConfigurationDataStore(**kwargs)])


_SCENARIOS: dict[str, DriftScenario] = {
    "firmware_update_protection": DriftScenario(
        scenario_id="firmware_update_protection",
        description=(
            "HTTPS firmware-update interface vs HTTP/unencrypted configuration. "
            "Authentication is not compared: Mermaid leaves Interface.authenticated unknown."
        ),
        intended_mermaid=_HTTPS,
        observed_configuration=_iface(
            id="Upd__interface",
            protocol="HTTP",
            encrypted=SecurityStatus.disabled,
        ),
        expected_finding_properties=["encryption", "protocol"],
        expected_finding_count=2,
    ),
    "debug_interface_exposure": DriftScenario(
        scenario_id="debug_interface_exposure",
        description="Physical JTAG exposure vs external configuration.",
        intended_mermaid=_JTAG,
        observed_configuration=_iface(id="JTAG__interface", exposure=ExposureLevel.external),
        expected_finding_properties=["exposure"],
        expected_finding_count=1,
    ),
    "privileged_component": DriftScenario(
        scenario_id="privileged_component",
        description="Application privilege vs system privilege on the same component id.",
        intended_mermaid=_PRIV,
        observed_configuration=ConfigurationArtifact(
            components=[ConfigurationComponent(id="Svc", privilege_level=PrivilegeLevel.system)]
        ),
        expected_finding_properties=["privilege_level"],
        expected_finding_count=1,
    ),
    "firmware_authentication": DriftScenario(
        scenario_id="firmware_authentication",
        description="Annotated HTTPS firmware update vs observed authenticated=disabled.",
        intended_mermaid=_HTTPS_AUTH,
        observed_configuration=_iface(
            id="Upd__interface",
            protocol="HTTPS",
            encrypted=SecurityStatus.enabled,
            authenticated=SecurityStatus.disabled,
        ),
        expected_finding_properties=["authentication"],
        expected_finding_count=1,
    ),
    "sensitive_storage_encryption": DriftScenario(
        scenario_id="sensitive_storage_encryption",
        description="Annotated firmware flash vs observed encrypted=disabled.",
        intended_mermaid=_FLASH_ENC,
        observed_configuration=_store(id="Flash", encrypted=SecurityStatus.disabled),
        expected_finding_properties=["encryption"],
        expected_finding_count=1,
    ),
    "matching_known_properties": DriftScenario(
        scenario_id="matching_known_properties",
        description="Matching HTTPS and enabled encryption produce no drift.",
        intended_mermaid=_HTTPS,
        observed_configuration=_iface(
            id="Upd__interface",
            protocol="HTTPS",
            encrypted=SecurityStatus.enabled,
        ),
        expected_finding_properties=[],
        expected_finding_count=0,
    ),
    "intended_unknown_encryption": DriftScenario(
        scenario_id="intended_unknown_encryption",
        description="UNKNOWN intended encryption is not treated as disabled.",
        intended_mermaid=_MQTT,
        observed_configuration=_iface(id="Upd__interface", encrypted=SecurityStatus.disabled),
        expected_finding_properties=[],
        expected_finding_count=0,
    ),
    "observed_unknown_encryption": DriftScenario(
        scenario_id="observed_unknown_encryption",
        description="UNKNOWN observed encryption is not treated as disabled.",
        intended_mermaid=_HTTPS,
        observed_configuration=_iface(
            id="Upd__interface",
            protocol="HTTPS",
            encrypted=SecurityStatus.unknown,
        ),
        expected_finding_properties=[],
        expected_finding_count=0,
    ),
    "missing_observed_encryption": DriftScenario(
        scenario_id="missing_observed_encryption",
        description="Omitted observed encryption stays unknown, not insecure.",
        intended_mermaid=_HTTPS,
        observed_configuration=_iface(id="Upd__interface", protocol="HTTPS"),
        expected_finding_properties=[],
        expected_finding_count=0,
    ),
    "unmatched_entity_ids": DriftScenario(
        scenario_id="unmatched_entity_ids",
        description="Different interface ids are not fuzzy-matched.",
        intended_mermaid=_HTTPS,
        observed_configuration=_iface(
            id="Other__interface",
            protocol="HTTP",
            encrypted=SecurityStatus.disabled,
        ),
        expected_finding_properties=[],
        expected_finding_count=0,
    ),
}
