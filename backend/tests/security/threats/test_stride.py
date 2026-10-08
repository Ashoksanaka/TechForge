from app.model.canonical import CanonicalModel, System
from app.model.entities import AttackSurface, Component, Interface, SecurityProperty
from app.model.enums import (
    ComponentType,
    ExposureLevel,
    InterfaceType,
    PrivilegeLevel,
    SecurityStatus,
    ThreatFramework,
    ThreatStatus,
    TrustLevel,
)
from app.model.evidence import Evidence, EvidenceLocation
from app.model.enums import ExtractionMethod, SourceType
from app.security.threats import generate_threats


def _model(**kwargs) -> CanonicalModel:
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


def _component(**kwargs) -> Component:
    values = dict(
        id="c1",
        name="MQTT Service",
        type=ComponentType.service,
        privilege_level=PrivilegeLevel.unknown,
        trust_level=TrustLevel.unknown,
        evidence=["e1"],
    )
    values.update(kwargs)
    return Component(**values)


def _surface(**kwargs) -> AttackSurface:
    values = dict(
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
    values.update(kwargs)
    return AttackSurface(**values)


def test_each_stride_category_can_be_generated() -> None:
    network = _model(
        components=[_component(privilege_level=PrivilegeLevel.system)],
        attack_surfaces=[_surface()],
        security_properties=[
            SecurityProperty(
                id="p1",
                name="audit_logging",
                target="c1",
                value="disabled",
                evidence=["e1"],
                confidence=0.8,
            )
        ],
    )
    categories = {item.category for item in generate_threats(network) if item.framework is ThreatFramework.STRIDE}
    assert categories >= {
        "Spoofing",
        "Tampering",
        "Repudiation",
        "Information Disclosure",
        "Denial of Service",
        "Elevation of Privilege",
    }


def test_mqtt_produces_plausible_stride_candidates() -> None:
    model = _model(components=[_component()], attack_surfaces=[_surface()])
    stride = [item for item in generate_threats(model) if item.framework is ThreatFramework.STRIDE]
    cats = {item.category for item in stride}
    assert {"Spoofing", "Tampering", "Information Disclosure", "Denial of Service"} <= cats
    assert "Elevation of Privilege" not in cats
    assert all(item.status is ThreatStatus.candidate for item in stride)
