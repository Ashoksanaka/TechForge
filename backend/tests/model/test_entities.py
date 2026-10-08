import pytest
from pydantic import ValidationError

from app.model.entities import AttackSurface, Component, Interface
from app.model.enums import (
    ComponentType,
    ExposureLevel,
    InterfaceType,
    PrivilegeLevel,
    SecurityStatus,
    TrustLevel,
)


def test_component_can_be_created() -> None:
    component = Component(
        id="c1",
        name="Firmware",
        type=ComponentType.software,
        privilege_level=PrivilegeLevel.system,
        trust_level=TrustLevel.trusted,
    )
    assert component.id == "c1"
    assert component.interfaces == []
    assert component.assets == []
    assert component.evidence == []


def test_empty_component_id_rejected() -> None:
    with pytest.raises(ValidationError):
        Component(
            id="",
            name="Firmware",
            type=ComponentType.software,
            privilege_level=PrivilegeLevel.system,
            trust_level=TrustLevel.trusted,
        )


def test_interface_can_be_created() -> None:
    interface = Interface(
        id="i1",
        name="UART0",
        type=InterfaceType.physical,
        encrypted=SecurityStatus.unknown,
        authenticated=SecurityStatus.unknown,
        exposure=ExposureLevel.physical,
        component="c1",
    )
    assert interface.encrypted is SecurityStatus.unknown
    assert interface.authenticated is SecurityStatus.unknown


def test_unknown_encryption_and_authentication_remain_unknown() -> None:
    interface = Interface(
        id="i1",
        name="UART0",
        type=InterfaceType.physical,
        encrypted=SecurityStatus.unknown,
        authenticated=SecurityStatus.unknown,
        exposure=ExposureLevel.physical,
        component="c1",
    )
    dumped = interface.model_dump(mode="json")
    assert dumped["encrypted"] == "unknown"
    assert dumped["authenticated"] == "unknown"
    assert interface.encrypted is not SecurityStatus.disabled
    assert interface.authenticated is not SecurityStatus.disabled


def test_attack_surface_can_be_created() -> None:
    surface = AttackSurface(
        id="as1",
        name="UART command channel",
        category=InterfaceType.physical,
        component="c1",
        exposure=ExposureLevel.physical,
        authentication=SecurityStatus.unknown,
        encryption=SecurityStatus.unknown,
        input=True,
        output=True,
        evidence=["e1"],
        confidence=0.7,
    )
    assert surface.evidence == ["e1"]
    assert surface.confidence == 0.7
