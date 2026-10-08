from app.model.canonical import CanonicalModel, System
from app.model.entities import AttackSurface, Component
from app.model.enums import (
    ComponentType,
    ExtractionMethod,
    InterfaceType,
    PrivilegeLevel,
    SourceType,
    TrustLevel,
)
from app.model.evidence import Evidence, EvidenceLocation


def base_model(**kwargs) -> CanonicalModel:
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


def mqtt_component(privilege: PrivilegeLevel = PrivilegeLevel.unknown) -> Component:
    return Component(
        id="MQTT",
        name="MQTT Service",
        type=ComponentType.service,
        privilege_level=privilege,
        trust_level=TrustLevel.unknown,
        evidence=["e1"],
    )


def mqtt_surface(
    *,
    authentication,
    encryption,
    exposure,
) -> AttackSurface:
    return AttackSurface(
        id="as_AS-001_if1",
        name="MQTT Service",
        category=InterfaceType.network,
        interface="if1",
        component="MQTT",
        exposure=exposure,
        protocol="MQTT",
        authentication=authentication,
        encryption=encryption,
        input=True,
        output=False,
        evidence=["e1"],
        confidence=0.7,
    )
