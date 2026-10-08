from __future__ import annotations

import inspect

from app.evaluation.kimi_run import fingerprint
from app.model.canonical import CanonicalModel, System
from app.model.drift import DriftStatus
from app.model.entities import Component, DataStore, Interface
from app.model.enums import (
    ComponentType,
    Criticality,
    ExposureLevel,
    ExtractionMethod,
    InterfaceType,
    PrivilegeLevel,
    SecurityStatus,
    SourceType,
    TrustLevel,
)
from app.model.evidence import Evidence
from app.security.drift import compare_drift
from app.security.drift import compare as compare_module


def _arch_evidence(evidence_id: str = "e_arch", confidence: float = 0.9) -> Evidence:
    return Evidence(
        id=evidence_id,
        source_type=SourceType.architecture,
        artifact="intended.mmd",
        extraction_method=ExtractionMethod.parser,
        confidence=confidence,
    )


def _impl_evidence(evidence_id: str = "e_impl", confidence: float = 0.8) -> Evidence:
    return Evidence(
        id=evidence_id,
        source_type=SourceType.configuration,
        artifact="nginx.conf",
        extraction_method=ExtractionMethod.parser,
        confidence=confidence,
    )


def _interface(
    *,
    interface_id: str = "app_https",
    protocol: str | None = "HTTPS",
    encrypted: SecurityStatus = SecurityStatus.enabled,
    authenticated: SecurityStatus = SecurityStatus.enabled,
    exposure: ExposureLevel = ExposureLevel.external,
    interface_type: InterfaceType = InterfaceType.network,
    evidence: list[str] | None = None,
) -> Interface:
    return Interface(
        id=interface_id,
        name="App HTTPS",
        type=interface_type,
        protocol=protocol,
        encrypted=encrypted,
        authenticated=authenticated,
        exposure=exposure,
        component="app",
        evidence=["e_arch"] if evidence is None else list(evidence),
    )


def _component(
    *,
    component_id: str = "svc",
    privilege_level: PrivilegeLevel = PrivilegeLevel.user,
    evidence: list[str] | None = None,
) -> Component:
    return Component(
        id=component_id,
        name="Service",
        type=ComponentType.service,
        privilege_level=privilege_level,
        trust_level=TrustLevel.trusted,
        evidence=["e_arch"] if evidence is None else list(evidence),
    )


def _store(
    *,
    store_id: str = "db",
    encrypted: SecurityStatus = SecurityStatus.enabled,
    evidence: list[str] | None = None,
) -> DataStore:
    return DataStore(
        id=store_id,
        name="Database",
        type="database",
        component="app",
        encrypted=encrypted,
        evidence=["e_arch"] if evidence is None else list(evidence),
    )


def _model(
    *,
    evidence: list[Evidence],
    interfaces: list[Interface] | None = None,
    components: list[Component] | None = None,
    data_stores: list[DataStore] | None = None,
) -> CanonicalModel:
    return CanonicalModel(
        system=System(id="system", name="test", version="1"),
        evidence=evidence,
        interfaces=interfaces or [],
        components=components or [],
        data_stores=data_stores or [],
    )


def _pair(
    intended_iface: Interface,
    observed_iface: Interface,
    *,
    intended_evidence: list[Evidence] | None = None,
    observed_evidence: list[Evidence] | None = None,
) -> tuple[CanonicalModel, CanonicalModel]:
    observed_iface = observed_iface.model_copy(
        update={"evidence": observed_iface.evidence or ["e_impl"]}
    )
    if observed_iface.evidence == ["e_arch"]:
        observed_iface = observed_iface.model_copy(update={"evidence": ["e_impl"]})
    intended = _model(
        evidence=intended_evidence or [_arch_evidence()],
        interfaces=[intended_iface],
    )
    observed = _model(
        evidence=observed_evidence or [_impl_evidence()],
        interfaces=[observed_iface],
    )
    return intended, observed


# A
def test_https_enabled_vs_http_disabled_emits_two_findings() -> None:
    intended, observed = _pair(
        _interface(protocol="HTTPS", encrypted=SecurityStatus.enabled),
        _interface(protocol="HTTP", encrypted=SecurityStatus.disabled, evidence=["e_impl"]),
    )
    findings = compare_drift(intended, observed)
    assert [item.property_name for item in findings] == ["encryption", "protocol"]
    assert findings[0].id == "drift_app_https_encryption"
    assert findings[0].expected == "enabled"
    assert findings[0].observed == "disabled"
    assert findings[1].id == "drift_app_https_protocol"
    assert findings[1].expected == "HTTPS"
    assert findings[1].observed == "HTTP"
    assert findings[0].entity_id == findings[1].entity_id == "app_https"
    assert findings[0].reason == (
        "Architecture evidence states encryption=enabled, "
        "while implementation/configuration evidence states encryption=disabled."
    )
    assert findings[1].reason == (
        "Architecture evidence states protocol=HTTPS, "
        "while implementation/configuration evidence states protocol=HTTP."
    )
    for item in findings:
        assert item.property_name in item.reason
        assert item.expected in item.reason
        assert item.observed in item.reason
        assert "exploit" not in item.reason.lower()
        assert "vulnerable" not in item.reason.lower()


# B
def test_matching_known_values_emit_no_findings() -> None:
    intended, observed = _pair(
        _interface(),
        _interface(evidence=["e_impl"]),
    )
    assert compare_drift(intended, observed) == []


# C
def test_unknown_expected_encryption_is_not_insecure() -> None:
    intended, observed = _pair(
        _interface(encrypted=SecurityStatus.unknown),
        _interface(encrypted=SecurityStatus.disabled, evidence=["e_impl"]),
    )
    assert all(item.property_name != "encryption" for item in compare_drift(intended, observed))


# D
def test_unknown_observed_encryption_is_not_insecure() -> None:
    intended, observed = _pair(
        _interface(encrypted=SecurityStatus.enabled),
        _interface(encrypted=SecurityStatus.unknown, evidence=["e_impl"]),
    )
    assert all(item.property_name != "encryption" for item in compare_drift(intended, observed))


# E
def test_missing_protocol_is_not_a_finding() -> None:
    intended, observed = _pair(
        _interface(protocol=None),
        _interface(protocol="HTTP", evidence=["e_impl"]),
    )
    assert all(item.property_name != "protocol" for item in compare_drift(intended, observed))


# F
def test_empty_protocol_is_not_a_finding() -> None:
    intended, observed = _pair(
        _interface(protocol="HTTPS"),
        _interface(protocol="   ", evidence=["e_impl"]),
    )
    assert all(item.property_name != "protocol" for item in compare_drift(intended, observed))


# G
def test_missing_or_unresolvable_evidence_emits_no_finding() -> None:
    intended = _model(
        evidence=[_arch_evidence()],
        interfaces=[_interface(evidence=[])],
    )
    observed = _model(
        evidence=[_impl_evidence()],
        interfaces=[_interface(protocol="HTTP", encrypted=SecurityStatus.disabled, evidence=["e_impl"])],
    )
    assert compare_drift(intended, observed) == []

    intended = _model(
        evidence=[_arch_evidence()],
        interfaces=[_interface(evidence=["missing"])],
    )
    assert compare_drift(intended, observed) == []


# H
def test_architecture_only_observed_evidence_is_refused() -> None:
    intended = _model(
        evidence=[_arch_evidence()],
        interfaces=[_interface()],
    )
    observed = _model(
        evidence=[_arch_evidence(evidence_id="e_obs")],
        interfaces=[
            _interface(protocol="HTTP", encrypted=SecurityStatus.disabled, evidence=["e_obs"]),
        ],
    )
    assert compare_drift(intended, observed) == []


# I
def test_evidence_ids_are_preserved_from_catalogs() -> None:
    intended, observed = _pair(
        _interface(protocol="HTTPS", encrypted=SecurityStatus.enabled),
        _interface(protocol="HTTP", encrypted=SecurityStatus.disabled, evidence=["e_impl"]),
    )
    findings = compare_drift(intended, observed)
    assert findings
    for item in findings:
        assert item.architecture_evidence_id == "e_arch"
        assert item.implementation_evidence_id == "e_impl"


# J
def test_exact_id_match_only_no_fuzzy_names() -> None:
    intended = _model(
        evidence=[_arch_evidence()],
        interfaces=[_interface(interface_id="app_https", protocol="HTTPS")],
    )
    observed = _model(
        evidence=[_impl_evidence()],
        interfaces=[
            _interface(
                interface_id="app_http",
                protocol="HTTP",
                encrypted=SecurityStatus.disabled,
                evidence=["e_impl"],
            )
        ],
    )
    assert compare_drift(intended, observed) == []


# K
def test_component_privilege_drift() -> None:
    intended = _model(
        evidence=[_arch_evidence()],
        components=[_component(privilege_level=PrivilegeLevel.user)],
    )
    observed = _model(
        evidence=[_impl_evidence()],
        components=[_component(privilege_level=PrivilegeLevel.system, evidence=["e_impl"])],
    )
    findings = compare_drift(intended, observed)
    assert len(findings) == 1
    assert findings[0].id == "drift_svc_privilege_level"
    assert findings[0].expected == "user"
    assert findings[0].observed == "system"


# L
def test_unknown_privilege_is_not_a_finding() -> None:
    intended = _model(
        evidence=[_arch_evidence()],
        components=[_component(privilege_level=PrivilegeLevel.unknown)],
    )
    observed = _model(
        evidence=[_impl_evidence()],
        components=[_component(privilege_level=PrivilegeLevel.system, evidence=["e_impl"])],
    )
    assert compare_drift(intended, observed) == []


# M
def test_datastore_encryption_drift() -> None:
    intended = _model(
        evidence=[_arch_evidence()],
        data_stores=[_store(encrypted=SecurityStatus.enabled)],
    )
    observed = _model(
        evidence=[_impl_evidence()],
        data_stores=[_store(encrypted=SecurityStatus.disabled, evidence=["e_impl"])],
    )
    findings = compare_drift(intended, observed)
    assert len(findings) == 1
    assert findings[0].id == "drift_db_encryption"
    assert findings[0].expected == "enabled"
    assert findings[0].observed == "disabled"


# N
def test_compare_does_not_mutate_intended_fingerprint() -> None:
    intended, observed = _pair(
        _interface(protocol="HTTPS", encrypted=SecurityStatus.enabled),
        _interface(protocol="HTTP", encrypted=SecurityStatus.disabled, evidence=["e_impl"]),
    )
    before = fingerprint(intended)
    dump = intended.model_dump()
    findings = compare_drift(intended, observed)
    assert findings
    assert fingerprint(intended) == before
    assert intended.model_dump() == dump


# O
def test_severity_status_and_confidence_are_conservative() -> None:
    intended, observed = _pair(
        _interface(protocol="HTTPS"),
        _interface(protocol="HTTP", evidence=["e_impl"]),
        intended_evidence=[_arch_evidence(confidence=0.9)],
        observed_evidence=[_impl_evidence(confidence=0.8)],
    )
    findings = compare_drift(intended, observed)
    assert findings
    for item in findings:
        assert item.severity is Criticality.unknown
        assert item.status is DriftStatus.candidate
        assert item.confidence <= 0.5
        assert item.confidence == 0.5
        assert any("candidate mismatch" in note.lower() for note in item.assumptions)
        assert any("not" in note.lower() and "exploit" in note.lower() for note in item.assumptions)


def test_comparator_does_not_import_external_providers() -> None:
    source = inspect.getsource(compare_module)
    assert "gemini" not in source.lower()
    assert "nvidia" not in source.lower()
    assert "httpx" not in source.lower()
    assert "requests" not in source.lower()
