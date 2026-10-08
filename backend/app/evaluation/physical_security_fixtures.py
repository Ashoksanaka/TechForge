"""Evaluation-only synthetic architectures for explicit physical-security capabilities.

These CanonicalModels are not dataset mermaid and must not be added to the eight
production scenarios.
"""

from __future__ import annotations

from app.model.canonical import CanonicalModel, System
from app.model.entities import AttackSurface, Component, Interface
from app.model.enums import (
    ComponentType,
    ExposureLevel,
    InterfaceType,
    PrivilegeLevel,
    SecurityStatus,
    TrustLevel,
)

SYNTHETIC_INJECTED_RECORD_IDS = (
    "physical:fi_voltage_instructionskip",
    "physical:fi_dbg",
    "physical:attack_15",
    "fido:sca_sk_emfi",
)

_EVIDENCE = ["ev_synth"]


def fixture_voltage_glitch() -> CanonicalModel:
    return _physical_pair(
        system_id="synth_voltage_glitch",
        system_name="Voltage Glitch Lab",
        extra_name="Voltage Glitch Controller",
        extra_id="c_glitch",
        interface_name="Glitch Generator",
        protocol="Voltage Glitch",
    )


def fixture_emfi() -> CanonicalModel:
    return _physical_pair(
        system_id="synth_emfi",
        system_name="EMFI Lab",
        extra_name="EMFI Controller",
        extra_id="c_emfi",
        interface_name="EMFI Probe",
        protocol="EMFI",
    )


def fixture_jtag() -> CanonicalModel:
    return _physical_pair(
        system_id="synth_jtag",
        system_name="JTAG Debug Board",
        extra_name="Debug Adapter",
        extra_id="c_debug",
        interface_name="JTAG",
        protocol="JTAG",
    )


def fixture_test_pad() -> CanonicalModel:
    return _physical_pair(
        system_id="synth_test_pad",
        system_name="Test Pad Board",
        extra_name="Probe Station",
        extra_id="c_probe",
        interface_name="Test Pad",
        protocol=None,
    )


def synthetic_fixtures() -> dict[str, CanonicalModel]:
    return {
        "synth_voltage_glitch": fixture_voltage_glitch(),
        "synth_emfi": fixture_emfi(),
        "synth_jtag": fixture_jtag(),
        "synth_test_pad": fixture_test_pad(),
    }


def _physical_pair(
    *,
    system_id: str,
    system_name: str,
    extra_name: str,
    extra_id: str,
    interface_name: str,
    protocol: str | None,
) -> CanonicalModel:
    mcu = Component(
        id="c_mcu",
        name="MCU",
        type=ComponentType.hardware,
        privilege_level=PrivilegeLevel.hardware,
        trust_level=TrustLevel.unknown,
        interfaces=["if_phys"],
        evidence=list(_EVIDENCE),
    )
    extra = Component(
        id=extra_id,
        name=extra_name,
        type=ComponentType.hardware,
        privilege_level=PrivilegeLevel.hardware,
        trust_level=TrustLevel.unknown,
        evidence=list(_EVIDENCE),
    )
    interface = Interface(
        id="if_phys",
        name=interface_name,
        type=InterfaceType.physical,
        protocol=protocol,
        encrypted=SecurityStatus.unknown,
        authenticated=SecurityStatus.unknown,
        exposure=ExposureLevel.physical,
        component="c_mcu",
        evidence=list(_EVIDENCE),
    )
    surface = AttackSurface(
        id="as_phys",
        name=interface_name,
        category=InterfaceType.physical,
        interface="if_phys",
        component="c_mcu",
        exposure=ExposureLevel.physical,
        protocol=protocol,
        authentication=SecurityStatus.unknown,
        encryption=SecurityStatus.unknown,
        input=True,
        output=True,
        evidence=list(_EVIDENCE),
        confidence=1.0,
    )
    return CanonicalModel(
        system=System(id=system_id, name=system_name, description=None, version="synth"),
        components=[mcu, extra],
        interfaces=[interface],
        attack_surfaces=[surface],
    )
