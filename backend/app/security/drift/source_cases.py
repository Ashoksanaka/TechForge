"""Controlled architecture/source CanonicalModel pairs for alignment tests."""

from __future__ import annotations

from app.model.canonical import CanonicalModel, System
from app.model.entities import Component, DataStore, DataFlow, Interface
from app.model.enums import (
    ComponentType,
    ExposureLevel,
    ExtractionMethod,
    FlowDirection,
    InterfaceType,
    PrivilegeLevel,
    SecurityStatus,
    SourceType,
    TrustLevel,
)
from app.model.evidence import Evidence


def architecture_evidence(evidence_id: str = "e_arch") -> Evidence:
    return Evidence(
        id=evidence_id,
        source_type=SourceType.architecture,
        artifact="intended.mmd",
        extraction_method=ExtractionMethod.parser,
        confidence=0.9,
    )


def source_evidence(evidence_id: str = "e_src") -> Evidence:
    return Evidence(
        id=evidence_id,
        source_type=SourceType.source_code,
        artifact="firmware.c",
        extraction_method=ExtractionMethod.static_analysis,
        confidence=0.8,
    )


def interface(
    *,
    interface_id: str,
    name: str,
    protocol: str | None,
    evidence: str,
    encrypted: SecurityStatus = SecurityStatus.unknown,
    authenticated: SecurityStatus = SecurityStatus.unknown,
    exposure: ExposureLevel = ExposureLevel.unknown,
    interface_type: InterfaceType = InterfaceType.network,
    component: str = "cmp",
) -> Interface:
    return Interface(
        id=interface_id,
        name=name,
        type=interface_type,
        protocol=protocol,
        encrypted=encrypted,
        authenticated=authenticated,
        exposure=exposure,
        component=component,
        evidence=[evidence],
    )


def component(*, component_id: str, name: str, evidence: str, privilege: PrivilegeLevel = PrivilegeLevel.unknown) -> Component:
    return Component(
        id=component_id,
        name=name,
        type=ComponentType.software,
        privilege_level=privilege,
        trust_level=TrustLevel.unknown,
        evidence=[evidence],
    )


def store(*, store_id: str, name: str, evidence: str, encrypted: SecurityStatus = SecurityStatus.unknown) -> DataStore:
    return DataStore(
        id=store_id,
        name=name,
        type="flash",
        component="cmp",
        encrypted=encrypted,
        evidence=[evidence],
    )


def model(
    *,
    system_id: str,
    evidence: list[Evidence],
    interfaces: list[Interface] | None = None,
    components: list[Component] | None = None,
    data_stores: list[DataStore] | None = None,
    data_flows: list[DataFlow] | None = None,
) -> CanonicalModel:
    return CanonicalModel(
        system=System(id=system_id, name=system_id, version="source_alignment_v1"),
        evidence=evidence,
        interfaces=interfaces or [],
        components=components or [],
        data_stores=data_stores or [],
        data_flows=data_flows or [],
    )


def flow(
    *,
    flow_id: str,
    source: str,
    destination: str,
    protocol: str | None,
    evidence: str,
) -> DataFlow:
    return DataFlow(
        id=flow_id,
        source=source,
        destination=destination,
        protocol=protocol,
        data=None,
        direction=FlowDirection.outbound,
        crosses_trust_boundary=False,
        evidence=[evidence],
    )


def case_models(case_id: str) -> tuple[CanonicalModel, CanonicalModel]:
    arch_e = architecture_evidence()
    src_e = source_evidence()
    if case_id == "A":
        return (
            model(
                system_id="arch",
                evidence=[arch_e],
                interfaces=[
                    interface(
                        interface_id="arch_https",
                        name="HTTPS Firmware Update",
                        protocol="HTTPS",
                        evidence="e_arch",
                    )
                ],
            ),
            model(
                system_id="src",
                evidence=[src_e],
                interfaces=[
                    interface(
                        interface_id="src_https",
                        name="HTTPS firmware update implementation",
                        protocol="HTTPS",
                        evidence="e_src",
                    )
                ],
            ),
        )
    if case_id == "B":
        intended, _ = case_models("A")
        return (
            intended,
            model(
                system_id="src",
                evidence=[src_e],
                interfaces=[
                    interface(
                        interface_id="src_http",
                        name="HTTP firmware update implementation",
                        protocol="HTTP",
                        evidence="e_src",
                    )
                ],
            ),
        )
    if case_id == "C":
        return (
            model(
                system_id="arch",
                evidence=[arch_e],
                interfaces=[
                    interface(
                        interface_id="arch_https",
                        name="HTTPS Firmware Update",
                        protocol="HTTPS",
                        evidence="e_arch",
                        encrypted=SecurityStatus.enabled,
                    )
                ],
            ),
            model(
                system_id="src",
                evidence=[src_e],
                interfaces=[
                    interface(
                        interface_id="src_https",
                        name="HTTPS firmware update implementation",
                        protocol="HTTPS",
                        evidence="e_src",
                        encrypted=SecurityStatus.unknown,
                    )
                ],
            ),
        )
    if case_id == "D":
        intended, _ = case_models("C")
        return (
            intended,
            model(
                system_id="src",
                evidence=[src_e],
                interfaces=[
                    interface(
                        interface_id="src_https",
                        name="HTTPS firmware update implementation",
                        protocol="HTTPS",
                        evidence="e_src",
                        encrypted=SecurityStatus.disabled,
                    )
                ],
            ),
        )
    if case_id == "E":
        return (
            model(
                system_id="arch",
                evidence=[arch_e],
                interfaces=[
                    interface(
                        interface_id="arch_mqtt",
                        name="MQTT",
                        protocol="MQTT",
                        evidence="e_arch",
                        authenticated=SecurityStatus.enabled,
                    )
                ],
            ),
            model(
                system_id="src",
                evidence=[src_e],
                interfaces=[
                    interface(
                        interface_id="src_mqtt",
                        name="MQTT",
                        protocol="MQTT",
                        evidence="e_src",
                        authenticated=SecurityStatus.unknown,
                    )
                ],
            ),
        )
    if case_id == "F":
        intended, _ = case_models("E")
        return (
            intended,
            model(
                system_id="src",
                evidence=[src_e],
                interfaces=[
                    interface(
                        interface_id="src_mqtt",
                        name="MQTT",
                        protocol="MQTT",
                        evidence="e_src",
                        authenticated=SecurityStatus.disabled,
                    )
                ],
            ),
        )
    if case_id == "G":
        return (
            model(
                system_id="arch",
                evidence=[arch_e],
                interfaces=[
                    interface(interface_id="arch_jtag", name="JTAG", protocol="JTAG", evidence="e_arch", interface_type=InterfaceType.physical),
                    interface(interface_id="arch_https", name="HTTPS", protocol="HTTPS", evidence="e_arch"),
                ],
            ),
            model(
                system_id="src",
                evidence=[src_e],
                interfaces=[
                    interface(interface_id="src_https", name="HTTPS", protocol="HTTPS", evidence="e_src"),
                ],
            ),
        )
    if case_id == "H":
        return (
            model(
                system_id="arch",
                evidence=[arch_e],
                interfaces=[interface(interface_id="arch_https", name="HTTPS", protocol="HTTPS", evidence="e_arch")],
            ),
            model(
                system_id="src",
                evidence=[src_e],
                interfaces=[
                    interface(interface_id="src_https", name="HTTPS", protocol="HTTPS", evidence="e_src"),
                    interface(interface_id="src_uart", name="UART", protocol="UART", evidence="e_src", interface_type=InterfaceType.physical),
                ],
            ),
        )
    raise KeyError(case_id)


CONTROLLED_EXPECTATIONS: dict[str, dict[str, object]] = {
    "A": {"findings": 0, "properties": []},
    "B": {"findings": 1, "properties": ["protocol"]},
    "C": {"findings": 0, "properties": []},
    "D": {"findings": 1, "properties": ["encryption"]},
    "E": {"findings": 0, "properties": []},
    "F": {"findings": 1, "properties": ["authentication"]},
    "G": {"findings": 0, "properties": [], "unmatched_architecture": 1},
    "H": {"findings": 0, "properties": [], "unmatched_implementation": 1},
}
