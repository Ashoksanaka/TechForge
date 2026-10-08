from app.model.canonical import CanonicalModel, System
from app.model.entities import AttackSurface, Component
from app.model.enums import (
    ComponentType,
    ExposureLevel,
    InterfaceType,
    PrivilegeLevel,
    SecurityStatus,
    ThreatFramework,
    TrustLevel,
)
from app.model.evidence import Evidence, EvidenceLocation
from app.model.enums import ExtractionMethod, SourceType
from app.security.threats import generate_threats


def _model(surface: AttackSurface, component: Component) -> CanonicalModel:
    return CanonicalModel(
        system=System(id="system", name="t", version="1"),
        components=[component],
        attack_surfaces=[surface],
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
    )


def test_jtag_produces_embedded_candidates() -> None:
    surface = AttackSurface(
        id="as_AS-008_jtag",
        name="JTAG Debug",
        category=InterfaceType.physical,
        interface="jtag__interface",
        component="jtag",
        exposure=ExposureLevel.unknown,
        protocol="JTAG",
        authentication=SecurityStatus.unknown,
        encryption=SecurityStatus.unknown,
        input=True,
        output=True,
        evidence=["e1"],
        confidence=0.8,
    )
    component = Component(
        id="jtag",
        name="JTAG Debug",
        type=ComponentType.hardware,
        privilege_level=PrivilegeLevel.unknown,
        trust_level=TrustLevel.unknown,
        evidence=["e1"],
    )
    categories = {
        item.category
        for item in generate_threats(_model(surface, component))
        if item.framework is ThreatFramework.EMB3D
    }
    assert {"jtag", "debug_interface", "physical_access"} <= categories
    assert "privileged_interaction" not in categories


def test_uart_produces_embedded_candidates() -> None:
    surface = AttackSurface(
        id="as_AS-009_uart",
        name="UART Console",
        category=InterfaceType.physical,
        interface="uart__interface",
        component="uart",
        exposure=ExposureLevel.unknown,
        protocol="UART",
        authentication=SecurityStatus.unknown,
        encryption=SecurityStatus.unknown,
        input=True,
        output=True,
        evidence=["e1"],
        confidence=0.8,
    )
    component = Component(
        id="uart",
        name="UART Console",
        type=ComponentType.hardware,
        privilege_level=PrivilegeLevel.unknown,
        trust_level=TrustLevel.unknown,
        evidence=["e1"],
    )
    categories = {
        item.category
        for item in generate_threats(_model(surface, component))
        if item.framework is ThreatFramework.EMB3D
    }
    assert {"uart", "debug_interface"} <= categories
