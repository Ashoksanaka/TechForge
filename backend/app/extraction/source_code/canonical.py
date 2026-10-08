"""Map SourceCodeIR to CanonicalModel without security-property inference.

Observed implementation facts only. Not threat generation and not CanonicalModel
schema changes. Does not invoke STRIDE, attack trees, tests, TROPIC, or AI.
"""

from __future__ import annotations

from collections import defaultdict

from app.extraction.source_code.ids import entity_id
from app.extraction.source_code.models import SourceCodeIR
from app.model.canonical import CanonicalModel, System
from app.model.entities import Component, DataFlow, DataStore, Interface
from app.model.enums import (
    ComponentType,
    ExposureLevel,
    FlowDirection,
    InterfaceType,
    PrivilegeLevel,
    SecurityStatus,
    TrustLevel,
)

_INTERFACE_MAP: dict[str, tuple[InterfaceType, str | None]] = {
    "network": (InterfaceType.network, None),
    "uart": (InterfaceType.physical, "UART"),
    "spi": (InterfaceType.peripheral, "SPI"),
    "i2c": (InterfaceType.peripheral, "I2C"),
    "jtag": (InterfaceType.physical, "JTAG"),
    "gpio": (InterfaceType.peripheral, "GPIO"),
    "dma": (InterfaceType.memory, "DMA"),
    "mmio": (InterfaceType.memory, None),
}
_PROTOCOL_TYPE = InterfaceType.network
_FLASH_KINDS = frozenset({"flash_erase", "flash_write"})


def build_source_code_canonical_model(ir: SourceCodeIR) -> CanonicalModel:
    evidence_ids = {item.id for item in ir.evidence}
    component_id = entity_id("src_cmp", ir.artifact_root)
    component_evidence = _sorted_unique(item.id for item in ir.evidence)
    interfaces = _interfaces(ir, component_id, evidence_ids)
    stores = _flash_store(ir, component_id, evidence_ids)
    flows = _flash_flow(component_id, stores)
    component = Component(
        id=component_id,
        name=ir.artifact_root,
        type=ComponentType.software,
        technology="C/C++",
        privilege_level=PrivilegeLevel.unknown,
        trust_level=TrustLevel.unknown,
        interfaces=[item.id for item in interfaces],
        evidence=component_evidence,
    )
    return CanonicalModel(
        system=System(
            id=entity_id("src_sys", ir.artifact_root),
            name=ir.artifact_root,
            description="CanonicalModel mapped from C/C++ SourceCodeIR observed facts.",
            version="source_code_ir_v1",
        ),
        components=[component],
        interfaces=interfaces,
        data_flows=flows,
        data_stores=stores,
        evidence=sorted(ir.evidence, key=lambda item: item.id),
    )


def _sorted_unique(values) -> list[str]:
    return sorted(set(values))


def _valid(ids: list[str], catalog: set[str]) -> list[str]:
    resolved = [item for item in _sorted_unique(ids) if item in catalog]
    return resolved


def _interfaces(ir: SourceCodeIR, component_id: str, catalog: set[str]) -> list[Interface]:
    grouped: dict[str, list] = defaultdict(list)
    for item in ir.interface_indicators:
        grouped[item.kind].append(item)
    rows: list[Interface] = []
    for kind, hits in sorted(grouped.items()):
        if kind not in _INTERFACE_MAP:
            continue
        iface_type, protocol = _INTERFACE_MAP[kind]
        evid = _valid([eid for hit in hits for eid in hit.evidence], catalog)
        if not evid:
            continue
        ident = entity_id("src_iface", kind)
        rows.append(
            Interface(
                id=ident,
                name=protocol or kind.upper(),
                type=iface_type,
                protocol=protocol,
                encrypted=SecurityStatus.unknown,
                authenticated=SecurityStatus.unknown,
                exposure=ExposureLevel.unknown,
                component=component_id,
                evidence=evid,
            )
        )
    proto_grouped: dict[str, list] = defaultdict(list)
    for item in ir.protocol_indicators:
        proto_grouped[item.kind].append(item)
    for kind, hits in sorted(proto_grouped.items()):
        evid = _valid([eid for hit in hits for eid in hit.evidence], catalog)
        if not evid:
            continue
        protocol = kind.upper()
        rows.append(
            Interface(
                id=entity_id("src_iface", "proto", kind),
                name=protocol,
                type=_PROTOCOL_TYPE,
                protocol=protocol,
                encrypted=SecurityStatus.unknown,
                authenticated=SecurityStatus.unknown,
                exposure=ExposureLevel.unknown,
                component=component_id,
                evidence=evid,
            )
        )
    return sorted(rows, key=lambda item: item.id)


def _flash_store(ir: SourceCodeIR, component_id: str, catalog: set[str]) -> list[DataStore]:
    hits = [item for item in ir.security_api_indicators if item.kind in _FLASH_KINDS]
    evid = _valid([eid for item in hits for eid in item.evidence], catalog)
    if not evid:
        return []
    return [
        DataStore(
            id=entity_id("src_ds", "flash"),
            name="flash",
            type="flash",
            component=component_id,
            encrypted=SecurityStatus.unknown,
            accessible_by=[component_id],
            evidence=evid,
        )
    ]


def _flash_flow(component_id: str, stores: list[DataStore]) -> list[DataFlow]:
    if not stores:
        return []
    store = stores[0]
    evid = store.evidence
    if not evid:
        return []
    return [
        DataFlow(
            id=entity_id("src_flow", "flash"),
            source=component_id,
            destination=store.id,
            protocol=None,
            data=None,
            direction=FlowDirection.outbound,
            crosses_trust_boundary=False,
            evidence=evid,
        )
    ]
