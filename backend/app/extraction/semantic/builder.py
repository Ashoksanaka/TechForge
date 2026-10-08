"""Deterministic Architecture IR to Canonical Model classification.

Security fields stay unknown unless a closed Mermaid class vocabulary is present:
`auth_required` sets Interface.authenticated to enabled; `encryption_required`
sets DataStore.encrypted to enabled. Other class names are not security inference.
Natural-language labels are not used to infer those two fields. Protocol-based
HTTPS/HTTP encryption on interfaces is unchanged.
"""

from __future__ import annotations

from app.extraction.mermaid.models import ArchitectureIR, ParsedEdge, ParsedNode
from app.extraction.semantic.classifier import (
    classify_component_type,
    classify_exposure,
    classify_privilege,
    classify_technology,
    classify_trust,
    datastore_type,
    edge_protocol_and_data,
    explicit_security_properties,
    is_external_entity,
    is_firmware_capability,
    match_protocols,
)
from app.model.canonical import CanonicalModel, System
from app.model.entities import Component, DataFlow, DataStore, ExternalEntity, Interface, SecurityProperty
from app.model.enums import (
    ComponentType,
    ExtractionMethod,
    FlowDirection,
    InterfaceType,
    SecurityStatus,
    SourceType,
)
from app.model.evidence import Evidence, EvidenceLocation

_KEYWORD_CONFIDENCE = 0.8
_CLASS_AUTH_REQUIRED = "auth_required"
_CLASS_ENCRYPTION_REQUIRED = "encryption_required"


def build_canonical_model(architecture_ir: ArchitectureIR, artifact_name: str) -> CanonicalModel:
    evidence_by_key: dict[tuple[int, int], Evidence] = {}
    evidence_items: list[Evidence] = []
    evidence_seq = 1

    def evidence_for(node_or_edge: ParsedNode | ParsedEdge) -> str:
        nonlocal evidence_seq
        key = (node_or_edge.line_start, node_or_edge.line_end)
        existing = evidence_by_key.get(key)
        if existing:
            return existing.id
        item = Evidence(
            id=f"ev_{evidence_seq}",
            source_type=SourceType.architecture,
            artifact=artifact_name,
            location=EvidenceLocation(
                line_start=node_or_edge.line_start,
                line_end=node_or_edge.line_end,
            ),
            extraction_method=ExtractionMethod.parser,
            confidence=_KEYWORD_CONFIDENCE,
        )
        evidence_seq += 1
        evidence_by_key[key] = item
        evidence_items.append(item)
        return item.id

    external_entities: list[ExternalEntity] = []
    components: list[Component] = []
    data_stores: list[DataStore] = []
    interfaces: list[Interface] = []
    security_properties: list[SecurityProperty] = []
    interface_by_component: dict[str, list[Interface]] = {}
    property_seq = 1

    def add_properties(target: str, text: str, evidence_id: str) -> None:
        nonlocal property_seq
        for name, value in explicit_security_properties(text):
            security_properties.append(
                SecurityProperty(
                    id=f"prop_{property_seq}",
                    name=name,
                    target=target,
                    value=value,
                    evidence=[evidence_id],
                    confidence=_KEYWORD_CONFIDENCE,
                )
            )
            property_seq += 1

    def add_interface(node: ParsedNode, evidence_id: str, protocols: list) -> None:
        protocol = protocols[0] if protocols else None
        firmware = is_firmware_capability(node.label)
        if protocol is None and not firmware:
            return
        interface_type = protocol.interface_type if protocol else InterfaceType.firmware
        encrypted = SecurityStatus.unknown
        if protocol is not None and protocol.encrypted is not None:
            encrypted = protocol.encrypted
        authenticated = SecurityStatus.unknown
        if _CLASS_AUTH_REQUIRED in node.classes:
            authenticated = SecurityStatus.enabled
        interface = Interface(
            id=f"{node.id}__interface",
            name=node.label,
            type=interface_type,
            protocol=protocol.name if protocol else None,
            encrypted=encrypted,
            authenticated=authenticated,
            exposure=classify_exposure(node.label),
            component=node.id,
            evidence=[evidence_id],
        )
        interfaces.append(interface)
        interface_by_component.setdefault(node.id, []).append(interface)

    for node in architecture_ir.nodes:
        evidence_id = evidence_for(node)
        add_properties(node.id, node.label, evidence_id)
        store_type = datastore_type(node.label, node.shape)
        if is_external_entity(node.label):
            external_entities.append(
                ExternalEntity(
                    id=node.id,
                    name=node.label,
                    type=ComponentType.external,
                    trust_level=classify_trust(node.label, external=True),
                    evidence=[evidence_id],
                )
            )
            continue
        if store_type is not None:
            encrypted = SecurityStatus.unknown
            if _CLASS_ENCRYPTION_REQUIRED in node.classes:
                encrypted = SecurityStatus.enabled
            data_stores.append(
                DataStore(
                    id=node.id,
                    name=node.label,
                    type=store_type,
                    component=node.id,
                    encrypted=encrypted,
                    evidence=[evidence_id],
                )
            )
            continue
        protocols = match_protocols(node.label)
        component = Component(
            id=node.id,
            name=node.label,
            type=classify_component_type(node.label, protocols),
            technology=classify_technology(node.label, protocols),
            privilege_level=classify_privilege(node.label),
            trust_level=classify_trust(node.label, external=False),
            evidence=[evidence_id],
        )
        add_interface(node, evidence_id, protocols)
        if node.id in interface_by_component:
            component.interfaces = [item.id for item in interface_by_component[node.id]]
        components.append(component)

    data_flows: list[DataFlow] = []
    for index, edge in enumerate(architecture_ir.edges, start=1):
        evidence_id = evidence_for(edge)
        protocol, data = edge_protocol_and_data(edge.label)
        if edge.label:
            add_properties(f"flow_{index}", edge.label, evidence_id)
        interface_id = _interface_for_edge(edge, protocol, interface_by_component)
        data_flows.append(
            DataFlow(
                id=f"flow_{index}",
                source=edge.source,
                destination=edge.destination,
                interface=interface_id,
                protocol=protocol,
                data=data,
                direction=FlowDirection.unknown,
                crosses_trust_boundary=False,
                evidence=[evidence_id],
            )
        )

    return CanonicalModel(
        system=System(id="system", name=artifact_name, version="unspecified"),
        external_entities=external_entities,
        components=components,
        interfaces=interfaces,
        data_flows=data_flows,
        data_stores=data_stores,
        security_properties=security_properties,
        evidence=evidence_items,
    )


def _interface_for_edge(
    edge: ParsedEdge,
    protocol: str | None,
    interface_by_component: dict[str, list[Interface]],
) -> str | None:
    candidates = [
        *interface_by_component.get(edge.destination, []),
        *interface_by_component.get(edge.source, []),
    ]
    if protocol:
        for item in candidates:
            if item.protocol and item.protocol.upper() in protocol.upper():
                return item.id
    if len(candidates) == 1:
        return candidates[0].id
    return None
