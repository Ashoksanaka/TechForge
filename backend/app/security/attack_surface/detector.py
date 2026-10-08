from __future__ import annotations

import re

from app.extraction.semantic.classifier import load_protocol_registry
from app.model.canonical import CanonicalModel
from app.model.entities import AttackSurface, Component, DataFlow, Interface
from app.model.enums import (
    ComponentType,
    Criticality,
    ExposureLevel,
    InterfaceType,
    PrivilegeLevel,
    SecurityStatus,
    TrustLevel,
)
from app.security.attack_surface.models import AttackSurfaceRule
from app.security.attack_surface.rules import (
    AS_001,
    AS_002,
    AS_003,
    AS_004,
    AS_005,
    AS_006,
    AS_007,
    AS_008,
    AS_009,
    AS_010,
    AS_011,
    AS_012,
    AS_013,
    AS_014,
    AS_015,
    AS_016,
    AS_017,
    AS_018,
    AS_019,
    AS_020,
)

_DIRECT_CONFIDENCE = 0.8
_TOPOLOGY_CONFIDENCE = 0.7
_PERIPHERAL_PROTOCOLS = {"SPI", "I2C", "CAN", "GPIO"}
_DEBUG_PHYSICAL = {"JTAG", "UART", "USB"}
_ELEVATED_PRIVILEGE = {PrivilegeLevel.system, PrivilegeLevel.kernel, PrivilegeLevel.hardware}
_SENSITIVE_CRITICALITY = {Criticality.high, Criticality.critical}
_API_PROTOCOLS = {"HTTP", "HTTPS"}


def detect_attack_surfaces(model: CanonicalModel) -> list[AttackSurface]:
    index = _Index(model)
    surfaces: list[AttackSurface] = []
    seen: set[tuple[str, str, str]] = set()

    def add(surface: AttackSurface, rule: AttackSurfaceRule) -> None:
        key = (rule.id, surface.component if surface.interface is None else surface.interface, surface.category.value)
        # Dedup on rule + primary target + category. Prefer interface id when present.
        target = surface.interface or surface.component
        key = (rule.id, target, surface.category.value)
        if key in seen:
            return
        seen.add(key)
        surfaces.append(surface)

    for iface in model.interfaces:
        if iface.type is InterfaceType.network:
            add(_from_interface(index, iface, AS_001, InterfaceType.network), AS_001)
        if iface.type is InterfaceType.wireless:
            add(_from_interface(index, iface, AS_003, InterfaceType.wireless), AS_003)
        protocol = _canonical_protocol(iface.protocol)
        if protocol:
            category = _category_for_protocol(protocol, iface.type)
            add(_from_interface(index, iface, AS_004, category, protocol=protocol), AS_004)
        if protocol in _API_PROTOCOLS or iface.type is InterfaceType.application:
            add(_from_interface(index, iface, AS_005, InterfaceType.application, protocol=protocol), AS_005)
        if protocol == "JTAG" or _has_phrase(iface.name, "jtag"):
            add(_from_interface(index, iface, AS_008, InterfaceType.physical, protocol=protocol or "JTAG"), AS_008)
        if protocol == "UART" or _has_phrase(iface.name, "uart"):
            add(_from_interface(index, iface, AS_009, InterfaceType.physical, protocol=protocol or "UART"), AS_009)
        if protocol == "USB" or _has_phrase(iface.name, "usb"):
            add(_from_interface(index, iface, AS_010, InterfaceType.physical, protocol=protocol or "USB"), AS_010)
        if _is_peripheral_protocol(iface.protocol) or iface.type is InterfaceType.peripheral:
            add(
                _from_interface(
                    index,
                    iface,
                    AS_011,
                    InterfaceType.peripheral,
                    protocol=iface.protocol,
                ),
                AS_011,
            )
        if iface.type is InterfaceType.firmware or _is_firmware_update_text(iface.name):
            add(_from_interface(index, iface, AS_015, InterfaceType.firmware), AS_015)
        if _has_phrase(iface.name, "bootloader"):
            add(_from_interface(index, iface, AS_016, InterfaceType.firmware), AS_016)
        _maybe_memory_surface(index, add, iface.id, iface.name, iface.component, iface.evidence)

    for component in model.components:
        if component.type is ComponentType.service and index.service_reached_from_external(component.id):
            iface = index.network_interface_for(component.id)
            add(
                _surface(
                    index,
                    AS_002,
                    target_id=component.id,
                    name=f"{component.name} internet-facing service",
                    category=InterfaceType.network,
                    interface=iface.id if iface else None,
                    component=component.id,
                    protocol=iface.protocol if iface else None,
                    evidence=_merge_evidence(component.evidence, iface.evidence if iface else [], index.external_path_evidence(component.id)),
                    authentication=iface.authenticated if iface else SecurityStatus.unknown,
                    encryption=iface.encrypted if iface else SecurityStatus.unknown,
                    topology=True,
                ),
                AS_002,
            )
        blob = f"{component.name} {component.technology or ''}"
        _maybe_memory_surface(index, add, component.id, blob, component.id, component.evidence)
        if _has_phrase(blob, "bootloader"):
            add(
                _surface(
                    index,
                    AS_016,
                    target_id=component.id,
                    name=component.name,
                    category=InterfaceType.firmware,
                    component=component.id,
                    evidence=list(component.evidence),
                ),
                AS_016,
            )

    for flow in model.data_flows:
        protocol = _canonical_protocol(flow.protocol)
        if protocol:
            category = _category_for_protocol(protocol, InterfaceType.unknown)
            add(_from_flow(index, flow, AS_004, category, protocol=protocol), AS_004)
        if protocol in _API_PROTOCOLS:
            add(_from_flow(index, flow, AS_005, InterfaceType.application, protocol=protocol), AS_005)
        if index.is_untrusted_source(flow.source):
            add(_from_flow(index, flow, AS_006, _flow_category(index, flow)), AS_006)
        if _is_dangerous_sink(index, flow):
            add(_from_flow(index, flow, AS_007, InterfaceType.firmware, protocol=flow.protocol), AS_007)
        if _is_peripheral_protocol(flow.protocol):
            add(_from_flow(index, flow, AS_011, InterfaceType.peripheral, protocol=flow.protocol), AS_011)
        if _is_firmware_update_text(flow.data or "") or _is_firmware_update_text(flow.protocol or ""):
            add(_from_flow(index, flow, AS_015, InterfaceType.firmware), AS_015)
        if index.crosses_modeled_trust_boundary(flow):
            add(_from_flow(index, flow, AS_018, InterfaceType.unknown), AS_018)
        dest_component = index.components.get(flow.destination)
        if index.is_untrusted_source(flow.source) and dest_component is not None:
            if dest_component.privilege_level in _ELEVATED_PRIVILEGE:
                add(_from_flow(index, flow, AS_019, _flow_category(index, flow)), AS_019)
            if index.sensitive_assets_for(flow.destination):
                add(_from_flow(index, flow, AS_020, _flow_category(index, flow)), AS_020)
        if index.is_untrusted_source(flow.source) and index.sensitive_assets_for(flow.destination):
            add(_from_flow(index, flow, AS_020, _flow_category(index, flow)), AS_020)
        blob = f"{flow.data or ''} {flow.protocol or ''}"
        _maybe_memory_surface(index, add, flow.id, blob, flow.destination, flow.evidence)

    for store in model.data_stores:
        if store.type.lower() in {"flash", "eeprom"}:
            add(
                _surface(
                    index,
                    AS_017,
                    target_id=store.id,
                    name=store.name,
                    category=InterfaceType.storage,
                    component=store.component,
                    evidence=list(store.evidence),
                    encryption=store.encrypted,
                ),
                AS_017,
            )
        _maybe_memory_surface(index, add, store.id, f"{store.name} {store.type}", store.component, store.evidence)

    return surfaces


class _Index:
    def __init__(self, model: CanonicalModel) -> None:
        self.model = model
        self.components = {item.id: item for item in model.components}
        self.entities = {item.id: item for item in model.external_entities}
        self.interfaces = {item.id: item for item in model.interfaces}
        self.stores = {item.id: item for item in model.data_stores}
        self.assets = {item.id: item for item in model.assets}
        self.untrusted_ids = set(self.entities)
        self.untrusted_ids.update(
            item.id for item in model.components if item.trust_level is TrustLevel.untrusted
        )
        self.untrusted_ids.update(
            item.id for item in model.external_entities if item.trust_level is TrustLevel.untrusted
        )
        self.interfaces_by_component: dict[str, list[Interface]] = {}
        for iface in model.interfaces:
            self.interfaces_by_component.setdefault(iface.component, []).append(iface)

    def is_untrusted_source(self, source_id: str) -> bool:
        if source_id in self.entities:
            return True
        component = self.components.get(source_id)
        return component is not None and component.trust_level is TrustLevel.untrusted

    def network_interface_for(self, component_id: str) -> Interface | None:
        for iface in self.interfaces_by_component.get(component_id, []):
            if iface.type is InterfaceType.network:
                return iface
        return None

    def interface_for_id(self, interface_id: str | None) -> Interface | None:
        if interface_id is None:
            return None
        return self.interfaces.get(interface_id)

    def flows_to_target(self, target_id: str) -> list[DataFlow]:
        return [
            flow
            for flow in self.model.data_flows
            if flow.destination == target_id or flow.interface == target_id
        ]

    def flows_from_target(self, target_id: str) -> list[DataFlow]:
        return [flow for flow in self.model.data_flows if flow.source == target_id]

    def reached_from_untrusted(self, target_id: str) -> bool:
        for flow in self.model.data_flows:
            if not self.is_untrusted_source(flow.source):
                continue
            if flow.destination == target_id or flow.interface == target_id:
                return True
            iface = self.interface_for_id(flow.interface)
            if iface and iface.component == target_id:
                return True
            dest_ifaces = self.interfaces_by_component.get(flow.destination, [])
            if any(item.id == target_id or item.component == target_id for item in dest_ifaces):
                return True
        return False

    def service_reached_from_external(self, component_id: str) -> bool:
        if self.network_interface_for(component_id) is None:
            return False
        return self.reached_from_untrusted(component_id)

    def external_path_evidence(self, target_id: str) -> list[str]:
        evidence: list[str] = []
        for flow in self.model.data_flows:
            if self.is_untrusted_source(flow.source) and (
                flow.destination == target_id or flow.interface == target_id
            ):
                evidence.extend(flow.evidence)
        return evidence

    def infer_exposure(self, iface: Interface) -> tuple[ExposureLevel, bool]:
        if iface.exposure is not ExposureLevel.unknown:
            return iface.exposure, False
        if not self.reached_from_untrusted(iface.id) and not self.reached_from_untrusted(iface.component):
            return ExposureLevel.unknown, False
        protocol = _canonical_protocol(iface.protocol)
        if iface.type in {InterfaceType.network, InterfaceType.wireless, InterfaceType.application}:
            return ExposureLevel.external, True
        if iface.type is InterfaceType.physical or protocol in _DEBUG_PHYSICAL:
            return ExposureLevel.physical, True
        return ExposureLevel.unknown, True

    def io_flags(self, target_id: str, component_id: str) -> tuple[bool, bool]:
        incoming = bool(self.flows_to_target(target_id) or self.flows_to_target(component_id))
        outgoing = bool(self.flows_from_target(target_id) or self.flows_from_target(component_id))
        return incoming, outgoing

    def crosses_modeled_trust_boundary(self, flow: DataFlow) -> bool:
        if flow.crosses_trust_boundary:
            return bool(self.model.trust_boundaries)
        for boundary in self.model.trust_boundaries:
            endpoints = set(boundary.between)
            if flow.source in endpoints and flow.destination in endpoints:
                return True
        return False

    def sensitive_assets_for(self, destination_id: str) -> list[str]:
        found: list[str] = []
        for asset in self.model.assets:
            if asset.criticality not in _SENSITIVE_CRITICALITY:
                continue
            if destination_id in {asset.id, asset.owner}:
                found.append(asset.id)
        return found

    def firmware_components(self) -> set[str]:
        found = set()
        for iface in self.model.interfaces:
            if iface.type is InterfaceType.firmware or _is_firmware_update_text(iface.name):
                found.add(iface.component)
        for component in self.model.components:
            if _is_firmware_update_text(component.name) or _is_firmware_update_text(component.technology or ""):
                found.add(component.id)
        return found

    def flash_stores(self) -> set[str]:
        return {item.id for item in self.model.data_stores if item.type.lower() in {"flash", "eeprom"}}


def _known_protocols() -> set[str]:
    names = set()
    for name, spec in load_protocol_registry().items():
        names.add(name.upper())
        for alias in spec.get("aliases", []):
            names.add(str(alias).upper())
    return names


def _canonical_protocol(value: str | None) -> str | None:
    if not value:
        return None
    known = _known_protocols()
    if value.upper() in known:
        registry = load_protocol_registry()
        for name in registry:
            if name.upper() == value.upper():
                return name
        return value
    parts = [part.strip() for part in re.split(r"[/,]", value) if part.strip()]
    if len(parts) > 1 and all(part.upper() in known or _canonical_protocol(part) for part in parts):
        return value
    return None


def _is_peripheral_protocol(value: str | None) -> bool:
    if not value:
        return False
    parts = [part.strip().upper() for part in re.split(r"[/,]", value) if part.strip()]
    return bool(parts) and all(part in _PERIPHERAL_PROTOCOLS for part in parts)


def _category_for_protocol(protocol: str, fallback: InterfaceType) -> InterfaceType:
    registry = load_protocol_registry()
    key = protocol if protocol in registry else next((name for name in registry if name.upper() == protocol.upper()), None)
    if key:
        return InterfaceType(registry[key]["interface_type"])
    if _is_peripheral_protocol(protocol):
        return InterfaceType.peripheral
    return fallback if fallback is not InterfaceType.unknown else InterfaceType.network


def _has_phrase(text: str, phrase: str) -> bool:
    return re.search(rf"(?<![A-Za-z0-9]){re.escape(phrase)}(?![A-Za-z0-9])", text, flags=re.IGNORECASE) is not None


def _is_firmware_update_text(text: str) -> bool:
    return any(_has_phrase(text, phrase) for phrase in ("firmware update", "ota", "over-the-air"))


def _is_dangerous_sink(index: _Index, flow: DataFlow) -> bool:
    if flow.destination in index.firmware_components() or flow.destination in index.flash_stores():
        return True
    if _is_firmware_update_text(flow.data or ""):
        return True
    return False


def _flow_category(index: _Index, flow: DataFlow) -> InterfaceType:
    iface = index.interface_for_id(flow.interface)
    if iface:
        return iface.type
    protocol = _canonical_protocol(flow.protocol)
    if protocol:
        return _category_for_protocol(protocol, InterfaceType.unknown)
    return InterfaceType.unknown


def _merge_evidence(*groups: list[str]) -> list[str]:
    seen: list[str] = []
    for group in groups:
        for item in group:
            if item not in seen:
                seen.append(item)
    return seen


def _surface(
    index: _Index,
    rule: AttackSurfaceRule,
    *,
    target_id: str,
    name: str,
    category: InterfaceType,
    component: str,
    interface: str | None = None,
    protocol: str | None = None,
    evidence: list[str],
    authentication: SecurityStatus = SecurityStatus.unknown,
    encryption: SecurityStatus = SecurityStatus.unknown,
    topology: bool = False,
    assets_accessible: list[str] | None = None,
) -> AttackSurface:
    iface = index.interface_for_id(interface)
    exposure = ExposureLevel.unknown
    confidence = _DIRECT_CONFIDENCE
    if iface is not None:
        exposure, inferred = index.infer_exposure(iface)
        if inferred:
            confidence = _TOPOLOGY_CONFIDENCE
            evidence = _merge_evidence(evidence, index.external_path_evidence(iface.id), index.external_path_evidence(iface.component))
        authentication = iface.authenticated
        encryption = iface.encrypted
        protocol = protocol or iface.protocol
    incoming, outgoing = index.io_flags(interface or target_id, component)
    return AttackSurface(
        id=f"as_{rule.id}_{target_id}",
        name=name,
        category=category,
        interface=interface,
        component=component,
        exposure=exposure,
        protocol=protocol,
        authentication=authentication,
        encryption=encryption,
        input=incoming,
        output=outgoing,
        assets_accessible=assets_accessible or [],
        evidence=evidence,
        confidence=confidence,
    )


def _from_interface(
    index: _Index,
    iface: Interface,
    rule: AttackSurfaceRule,
    category: InterfaceType,
    protocol: str | None = None,
) -> AttackSurface:
    return _surface(
        index,
        rule,
        target_id=iface.id,
        name=iface.name,
        category=category,
        interface=iface.id,
        component=iface.component,
        protocol=protocol or iface.protocol,
        evidence=list(iface.evidence),
    )


def _from_flow(
    index: _Index,
    flow: DataFlow,
    rule: AttackSurfaceRule,
    category: InterfaceType,
    protocol: str | None = None,
) -> AttackSurface:
    dest = index.components.get(flow.destination)
    store = index.stores.get(flow.destination)
    component_id = dest.id if dest else (store.component if store else flow.destination)
    assets = index.sensitive_assets_for(flow.destination)
    return _surface(
        index,
        rule,
        target_id=flow.id,
        name=rule.name,
        category=category,
        interface=flow.interface,
        component=component_id,
        protocol=protocol or flow.protocol,
        evidence=_merge_evidence(flow.evidence),
        assets_accessible=assets,
        topology=index.is_untrusted_source(flow.source),
    )


def _maybe_memory_surface(index: _Index, add, target_id: str, text: str, component_id: str, evidence: list[str]) -> None:
    if _has_phrase(text, "mmio") or _has_phrase(text, "memory-mapped") or _has_phrase(text, "memory mapped"):
        add(
            _surface(
                index,
                AS_012,
                target_id=target_id,
                name=text.strip() or target_id,
                category=InterfaceType.memory,
                component=component_id,
                evidence=list(evidence),
            ),
            AS_012,
        )
    if _has_phrase(text, "dma"):
        add(
            _surface(
                index,
                AS_013,
                target_id=target_id,
                name=text.strip() or target_id,
                category=InterfaceType.memory,
                component=component_id,
                evidence=list(evidence),
            ),
            AS_013,
        )
    if _has_phrase(text, "shared memory"):
        add(
            _surface(
                index,
                AS_014,
                target_id=target_id,
                name=text.strip() or target_id,
                category=InterfaceType.memory,
                component=component_id,
                evidence=list(evidence),
            ),
            AS_014,
        )
