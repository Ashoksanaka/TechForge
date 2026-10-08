from app.model.canonical import CanonicalModel, System
from app.model.entities import AttackSurface, Component
from app.model.enums import (
    ComponentType,
    Criticality,
    ExposureLevel,
    ExtractionMethod,
    InterfaceType,
    PrivilegeLevel,
    SecurityStatus,
    SourceType,
    ThreatStatus,
    TrustLevel,
)
from app.model.evidence import Evidence, EvidenceLocation
from app.security.threats import generate_threats


def _base(**kwargs) -> CanonicalModel:
    return CanonicalModel(
        system=System(id="system", name="t", version="1"),
        evidence=[
            Evidence(
                id="e1",
                source_type=SourceType.architecture,
                artifact="t.mmd",
                location=EvidenceLocation(line_start=2, line_end=2),
                extraction_method=ExtractionMethod.parser,
                confidence=0.8,
            )
        ],
        **kwargs,
    )


def test_firmware_update_produces_tampering_candidates() -> None:
    model = _base(
        components=[
            Component(
                id="upd",
                name="Firmware Update Manager",
                type=ComponentType.software,
                privilege_level=PrivilegeLevel.unknown,
                trust_level=TrustLevel.unknown,
                evidence=["e1"],
            )
        ],
        attack_surfaces=[
            AttackSurface(
                id="as_AS-015_upd",
                name="Firmware Update Manager",
                category=InterfaceType.firmware,
                interface="upd__interface",
                component="upd",
                exposure=ExposureLevel.unknown,
                authentication=SecurityStatus.unknown,
                encryption=SecurityStatus.unknown,
                input=True,
                output=False,
                evidence=["e1"],
                confidence=0.8,
            )
        ],
    )
    threats = generate_threats(model)
    cats = {item.category for item in threats}
    assert "Tampering" in cats
    assert "Spoofing" in cats
    assert "firmware_update" in cats


def test_firmware_flash_produces_storage_threats() -> None:
    model = _base(
        components=[
            Component(
                id="flash",
                name="Firmware Flash",
                type=ComponentType.hardware,
                privilege_level=PrivilegeLevel.unknown,
                trust_level=TrustLevel.unknown,
                evidence=["e1"],
            )
        ],
        attack_surfaces=[
            AttackSurface(
                id="as_AS-017_flash",
                name="Firmware Flash",
                category=InterfaceType.storage,
                component="flash",
                exposure=ExposureLevel.unknown,
                authentication=SecurityStatus.unknown,
                encryption=SecurityStatus.unknown,
                input=True,
                output=False,
                evidence=["e1"],
                confidence=0.8,
            )
        ],
    )
    cats = {item.category for item in generate_threats(model)}
    assert "Tampering" in cats
    assert "firmware_storage" in cats
    assert "sensitive_data" in cats


def test_unknown_authentication_is_not_unauthenticated_vulnerability() -> None:
    model = _base(
        components=[
            Component(
                id="c1",
                name="MQTT Service",
                type=ComponentType.service,
                privilege_level=PrivilegeLevel.unknown,
                trust_level=TrustLevel.unknown,
                evidence=["e1"],
            )
        ],
        attack_surfaces=[
            AttackSurface(
                id="as_AS-001_if1",
                name="MQTT Service",
                category=InterfaceType.network,
                interface="if1",
                component="c1",
                exposure=ExposureLevel.external,
                protocol="MQTT",
                authentication=SecurityStatus.unknown,
                encryption=SecurityStatus.unknown,
                input=True,
                output=False,
                evidence=["e1"],
                confidence=0.7,
            )
        ],
    )
    text = " ".join(item.description.lower() for item in generate_threats(model))
    assert "unauthenticated vulnerability" not in text
    assert "is unauthenticated" not in text
    threats = generate_threats(model)
    assert any(
        "Authentication configuration is not specified by the architecture." in item.assumptions
        for item in threats
    )


def test_unknown_encryption_is_not_claimed_unencrypted() -> None:
    model = _base(
        components=[
            Component(
                id="c1",
                name="MQTT Service",
                type=ComponentType.service,
                privilege_level=PrivilegeLevel.unknown,
                trust_level=TrustLevel.unknown,
                evidence=["e1"],
            )
        ],
        attack_surfaces=[
            AttackSurface(
                id="as_AS-001_if1",
                name="MQTT Service",
                category=InterfaceType.network,
                interface="if1",
                component="c1",
                exposure=ExposureLevel.external,
                protocol="MQTT",
                authentication=SecurityStatus.unknown,
                encryption=SecurityStatus.unknown,
                input=True,
                output=False,
                evidence=["e1"],
                confidence=0.7,
            )
        ],
    )
    threats = generate_threats(model)
    text = " ".join(item.description.lower() for item in threats)
    assert "unencrypted" not in text
    assert any("Encryption state is unknown." in item.assumptions for item in threats)


def test_unknown_privilege_does_not_produce_elevation() -> None:
    model = _base(
        components=[
            Component(
                id="c1",
                name="MQTT Service",
                type=ComponentType.service,
                privilege_level=PrivilegeLevel.unknown,
                trust_level=TrustLevel.unknown,
                evidence=["e1"],
            )
        ],
        attack_surfaces=[
            AttackSurface(
                id="as_AS-001_if1",
                name="MQTT Service",
                category=InterfaceType.network,
                interface="if1",
                component="c1",
                exposure=ExposureLevel.external,
                protocol="MQTT",
                authentication=SecurityStatus.unknown,
                encryption=SecurityStatus.unknown,
                input=True,
                output=False,
                evidence=["e1"],
                confidence=0.7,
            )
        ],
    )
    cats = {item.category for item in generate_threats(model)}
    assert "Elevation of Privilege" not in cats
    assert "privileged_interaction" not in cats


def test_every_threat_has_evidence_and_is_candidate() -> None:
    model = _base(
        components=[
            Component(
                id="c1",
                name="MQTT Service",
                type=ComponentType.service,
                privilege_level=PrivilegeLevel.unknown,
                trust_level=TrustLevel.unknown,
                evidence=["e1"],
            )
        ],
        attack_surfaces=[
            AttackSurface(
                id="as_AS-001_if1",
                name="MQTT Service",
                category=InterfaceType.network,
                interface="if1",
                component="c1",
                exposure=ExposureLevel.external,
                protocol="MQTT",
                authentication=SecurityStatus.unknown,
                encryption=SecurityStatus.unknown,
                input=True,
                output=False,
                evidence=["e1"],
                confidence=0.7,
            )
        ],
    )
    threats = generate_threats(model)
    assert threats
    assert all(item.evidence for item in threats)
    assert all(item.status is ThreatStatus.candidate for item in threats)
    assert all(item.severity is Criticality.unknown for item in threats)


def test_threat_ids_are_deterministic_and_deduplicated() -> None:
    model = _base(
        components=[
            Component(
                id="c1",
                name="MQTT Service",
                type=ComponentType.service,
                privilege_level=PrivilegeLevel.unknown,
                trust_level=TrustLevel.unknown,
                evidence=["e1"],
            )
        ],
        attack_surfaces=[
            AttackSurface(
                id="as_AS-001_if1",
                name="MQTT Service",
                category=InterfaceType.network,
                interface="if1",
                component="c1",
                exposure=ExposureLevel.external,
                protocol="MQTT",
                authentication=SecurityStatus.unknown,
                encryption=SecurityStatus.unknown,
                input=True,
                output=False,
                evidence=["e1"],
                confidence=0.7,
            )
        ],
    )
    first = generate_threats(model)
    second = generate_threats(model)
    assert [item.id for item in first] == [item.id for item in second]
    assert len({item.id for item in first}) == len(first)
    keys = {(item.framework, item.category, item.target, item.attack_surface) for item in first}
    assert len(keys) == len(first)
