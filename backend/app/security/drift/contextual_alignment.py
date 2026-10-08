"""Bounded Level-3 contextual alignment (Task 1.85).

Only SPI/I2C flow↔interface and component/interface hierarchy.
Does not override Task 1.82 Level-1/2 matches. Does not implement general semantic alignment.
"""

from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from app.model.canonical import CanonicalModel
from app.model.drift import DriftFinding
from app.model.entities import DataFlow, Interface
from app.model.enums import ExposureLevel, InterfaceType, SecurityStatus
from app.security.drift.compare import compare_drift
from app.security.drift.source_alignment import (
    AlignmentKind,
    AlignmentResult,
    align_canonical_models,
    _canonical_protocol,
    _normalize_name,
)

_BUS = frozenset({"SPI", "I2C"})
_L3_CONFIDENCE = 0.6
AmbiguityStatus = Literal["unambiguous", "ambiguous", "not_applicable"]


class ContextualAlignmentPair(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1)
    architecture_entity_id: str
    source_entity_id: str
    alignment_level: Literal[3] = 3
    alignment_method: str
    architecture_evidence: list[str] = Field(default_factory=list)
    source_evidence: list[str] = Field(default_factory=list)
    rationale: str
    confidence: float = Field(ge=0.0, le=1.0)
    ambiguity_status: AmbiguityStatus
    supporting_facts: list[str] = Field(default_factory=list)
    candidate_set_size: int
    compare_architecture_id: str
    kind: Literal["flow_interface", "hierarchy_interface"]


class ContextualAmbiguity(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    architecture_entity_id: str
    candidate_source_ids: list[str] = Field(default_factory=list)
    alignment_method: str
    rationale: str
    ambiguity_status: AmbiguityStatus = "ambiguous"
    candidate_set_size: int
    supporting_facts: list[str] = Field(default_factory=list)


class ContextualAlignmentResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    baseline: AlignmentResult
    accepted: list[ContextualAlignmentPair] = Field(default_factory=list)
    ambiguous: list[ContextualAmbiguity] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


def align_contextual_models(
    architecture: CanonicalModel,
    implementation: CanonicalModel,
    identity_bindings: list | None = None,
    extra_implementation_ids: set[str] | None = None,
    binding_artifact_name: str = "observed.json",
) -> ContextualAlignmentResult:
    baseline = align_canonical_models(architecture, implementation)
    if identity_bindings:
        from app.security.drift.identity_binding_alignment import apply_identity_bindings

        baseline = apply_identity_bindings(
            baseline,
            identity_bindings,
            architecture,
            implementation,
            extra_implementation_ids=extra_implementation_ids,
            artifact_name=binding_artifact_name,
        )
    used_arch, used_src = _used_ids(baseline)
    accepted: list[ContextualAlignmentPair] = []
    ambiguous: list[ContextualAmbiguity] = []
    warnings: list[str] = list(baseline.warnings)
    _rule_a_flow_interface(architecture, implementation, baseline, used_arch, used_src, accepted, ambiguous, warnings)
    _rule_b_hierarchy(architecture, implementation, baseline, used_arch, used_src, accepted, ambiguous, warnings)
    return ContextualAlignmentResult(
        baseline=baseline,
        accepted=sorted(accepted, key=lambda item: item.id),
        ambiguous=sorted(ambiguous, key=lambda item: item.id),
        warnings=sorted(set(warnings)),
    )


def contextual_align_and_compare(
    architecture: CanonicalModel,
    implementation: CanonicalModel,
    identity_bindings: list | None = None,
    extra_implementation_ids: set[str] | None = None,
    binding_artifact_name: str = "observed.json",
) -> tuple[ContextualAlignmentResult, list[DriftFinding]]:
    result = align_contextual_models(
        architecture,
        implementation,
        identity_bindings=identity_bindings,
        extra_implementation_ids=extra_implementation_ids,
        binding_artifact_name=binding_artifact_name,
    )
    intended, observed = _models_for_drift(architecture, implementation, result)
    from app.security.drift.provenance import attach_alignment_provenance

    findings = attach_alignment_provenance(
        compare_drift(intended, observed),
        result.baseline,
        contextual_accepted=result.accepted,
    )
    return result, findings


def _used_ids(baseline: AlignmentResult) -> tuple[set[str], set[str]]:
    arch = {pair.architecture_entity_id for pair in baseline.matches if pair.architecture_entity_id}
    src = {pair.implementation_entity_id for pair in baseline.matches if pair.implementation_entity_id}
    return arch, src


def _component_map(baseline: AlignmentResult) -> dict[str, str]:
    mapping: dict[str, str] = {}
    for pair in baseline.matches:
        if pair.kind is AlignmentKind.component and pair.architecture_entity_id and pair.implementation_entity_id:
            mapping[pair.implementation_entity_id] = pair.architecture_entity_id
            mapping[pair.architecture_entity_id] = pair.implementation_entity_id
    return mapping


def _rule_a_flow_interface(
    architecture: CanonicalModel,
    implementation: CanonicalModel,
    baseline: AlignmentResult,
    used_arch: set[str],
    used_src: set[str],
    accepted: list[ContextualAlignmentPair],
    ambiguous: list[ContextualAmbiguity],
    warnings: list[str],
) -> None:
    comp_map = _component_map(baseline)
    for flow in sorted(architecture.data_flows, key=lambda item: item.id):
        tokens = _bus_tokens(flow.protocol)
        if not tokens:
            continue
        for token in tokens:
            key = f"{flow.id}:{token}"
            if key in used_arch or flow.id in used_arch:
                continue
            candidates = [
                iface
                for iface in implementation.interfaces
                if iface.id not in used_src
                and _canonical_protocol(iface.protocol) == token
                and _endpoint_compatible(flow, iface, comp_map)
            ]
            facts = [
                f"flow_protocol={flow.protocol}",
                f"token={token}",
                f"flow_source={flow.source}",
                f"flow_destination={flow.destination}",
            ]
            if len(candidates) > 1:
                ambiguous.append(
                    ContextualAmbiguity(
                        id=f"amb_l3_flow_{flow.id}_{token}",
                        architecture_entity_id=flow.id,
                        candidate_source_ids=[item.id for item in candidates],
                        alignment_method="flow_interface_protocol",
                        rationale="Multiple source interfaces satisfy SPI/I2C flow constraints; no tie-break.",
                        candidate_set_size=len(candidates),
                        supporting_facts=facts,
                    )
                )
                warnings.append(f"ambiguous Level-3 flow alignment for {flow.id} {token}")
                continue
            if len(candidates) != 1:
                continue
            iface = candidates[0]
            used_src.add(iface.id)
            used_arch.add(key)
            accepted.append(
                ContextualAlignmentPair(
                    id=f"align_l3_flow_{flow.id}_{token}_{iface.id}",
                    architecture_entity_id=flow.id,
                    source_entity_id=iface.id,
                    alignment_method="flow_interface_protocol",
                    architecture_evidence=list(flow.evidence),
                    source_evidence=list(iface.evidence),
                    rationale=(
                        "Explicit SPI/I2C flow protocol matches a unique source interface "
                        "whose component is Level-1/2 aligned to a flow endpoint."
                    ),
                    confidence=_L3_CONFIDENCE,
                    ambiguity_status="unambiguous",
                    supporting_facts=facts
                    + [
                        f"source_component={iface.component}",
                        f"endpoint_component_alignment={comp_map.get(iface.component)}",
                    ],
                    candidate_set_size=1,
                    compare_architecture_id=f"ctx_{flow.id}_{token}",
                    kind="flow_interface",
                )
            )


def _endpoint_compatible(flow: DataFlow, iface: Interface, comp_map: dict[str, str]) -> bool:
    aligned_arch = comp_map.get(iface.component)
    if not aligned_arch:
        return False
    return aligned_arch in {flow.source, flow.destination}


def _rule_b_hierarchy(
    architecture: CanonicalModel,
    implementation: CanonicalModel,
    baseline: AlignmentResult,
    used_arch: set[str],
    used_src: set[str],
    accepted: list[ContextualAlignmentPair],
    ambiguous: list[ContextualAmbiguity],
    warnings: list[str],
) -> None:
    comp_map = _component_map(baseline)
    unmatched_arch = [item for item in architecture.interfaces if item.id not in used_arch]
    unmatched_src = [item for item in implementation.interfaces if item.id not in used_src]
    candidates: list[tuple[Interface, Interface]] = []
    for arch_iface in unmatched_arch:
        parent_src = comp_map.get(arch_iface.component)
        if not parent_src:
            continue
        for src in unmatched_src:
            if src.component == parent_src and _hierarchy_compatible(arch_iface, src):
                candidates.append((arch_iface, src))
    by_arch: dict[str, list[Interface]] = {}
    by_src: dict[str, list[Interface]] = {}
    for arch_iface, src in candidates:
        by_arch.setdefault(arch_iface.id, []).append(src)
        by_src.setdefault(src.id, []).append(arch_iface)
    blocked_arch: set[str] = set()
    blocked_src: set[str] = set()
    for arch_id, srcs in by_arch.items():
        unique = {item.id for item in srcs}
        if len(unique) > 1:
            blocked_arch.add(arch_id)
            ambiguous.append(
                ContextualAmbiguity(
                    id=f"amb_l3_hier_{arch_id}",
                    architecture_entity_id=arch_id,
                    candidate_source_ids=sorted(unique),
                    alignment_method="hierarchy_interface",
                    rationale="Multiple source interfaces remain viable under aligned parent components; no tie-break.",
                    candidate_set_size=len(unique),
                    supporting_facts=[f"arch_interface={arch_id}"],
                )
            )
            warnings.append(f"ambiguous Level-3 hierarchy alignment for {arch_id}")
    for src_id, archs in by_src.items():
        unique = {item.id for item in archs}
        if len(unique) > 1:
            blocked_src.add(src_id)
            blocked_arch.update(unique)
            ambiguous.append(
                ContextualAmbiguity(
                    id=f"amb_l3_hier_src_{src_id}",
                    architecture_entity_id=sorted(unique)[0],
                    candidate_source_ids=[src_id],
                    alignment_method="hierarchy_interface",
                    rationale="The same source interface is viable for multiple architecture interfaces; no duplicate match.",
                    candidate_set_size=len(unique),
                    supporting_facts=[f"source_interface={src_id}", f"architecture_interfaces={sorted(unique)}"],
                )
            )
            warnings.append(f"ambiguous Level-3 hierarchy duplicate source {src_id}")
    seen_src: set[str] = set()
    for arch_iface, src in sorted(candidates, key=lambda item: (item[0].id, item[1].id)):
        if arch_iface.id in blocked_arch or src.id in blocked_src:
            continue
        if arch_iface.id in used_arch or src.id in used_src or src.id in seen_src:
            continue
        if any(pair.source_entity_id == src.id for pair in accepted):
            continue
        seen_src.add(src.id)
        used_src.add(src.id)
        used_arch.add(arch_iface.id)
        accepted.append(
            ContextualAlignmentPair(
                id=f"align_l3_hier_{arch_iface.id}_{src.id}",
                architecture_entity_id=arch_iface.id,
                source_entity_id=src.id,
                alignment_method="hierarchy_interface",
                architecture_evidence=list(arch_iface.evidence),
                source_evidence=list(src.evidence),
                rationale=(
                    "Parent components are Level-1/2 aligned; unmatched interfaces agree on type "
                    "and explicit protocol without duplicating a prior match."
                ),
                confidence=_L3_CONFIDENCE,
                ambiguity_status="unambiguous",
                supporting_facts=[
                    f"arch_component={arch_iface.component}",
                    f"aligned_source_component={src.component}",
                    f"arch_type={arch_iface.type.value}",
                    f"arch_protocol={arch_iface.protocol}",
                    f"source_protocol={src.protocol}",
                ],
                candidate_set_size=1,
                compare_architecture_id=arch_iface.id,
                kind="hierarchy_interface",
            )
        )



def _hierarchy_compatible(arch: Interface, src: Interface) -> bool:
    if arch.type is not src.type:
        return False
    arch_proto = _canonical_protocol(arch.protocol)
    src_proto = _canonical_protocol(src.protocol)
    if arch_proto and src_proto and arch_proto != src_proto:
        return False
    arch_name = _normalize_name(arch.name)
    src_name = _normalize_name(src.name)
    if arch_name and src_name and arch_name != src_name:
        return False
    return True


def _bus_tokens(protocol: str | None) -> list[str]:
    if not protocol:
        return []
    parts = [item.strip().upper() for item in re.split(r"[/,\s]+", protocol) if item.strip()]
    return [item for item in parts if item in _BUS]


def _models_for_drift(
    architecture: CanonicalModel, implementation: CanonicalModel, result: ContextualAlignmentResult
) -> tuple[CanonicalModel, CanonicalModel]:
    extras: list[Interface] = []
    iface_map: dict[str, str] = {}
    for pair in result.baseline.matches:
        if pair.kind is AlignmentKind.interface and pair.architecture_entity_id and pair.implementation_entity_id:
            iface_map[pair.implementation_entity_id] = pair.architecture_entity_id
    src_ifaces = {item.id: item for item in implementation.interfaces}
    for pair in result.accepted:
        iface_map[pair.source_entity_id] = pair.compare_architecture_id
        if pair.kind == "flow_interface":
            src = src_ifaces[pair.source_entity_id]
            token = _canonical_protocol(src.protocol) or "BUS"
            extras.append(
                Interface(
                    id=pair.compare_architecture_id,
                    name=token,
                    type=InterfaceType.peripheral,
                    protocol=token,
                    encrypted=SecurityStatus.unknown,
                    authenticated=SecurityStatus.unknown,
                    exposure=ExposureLevel.unknown,
                    component=src.component,
                    evidence=list(pair.architecture_evidence),
                )
            )
    comp_map: dict[str, str] = {}
    store_map: dict[str, str] = {}
    for pair in result.baseline.matches:
        if pair.kind is AlignmentKind.component and pair.architecture_entity_id and pair.implementation_entity_id:
            comp_map[pair.implementation_entity_id] = pair.architecture_entity_id
        if pair.kind is AlignmentKind.datastore and pair.architecture_entity_id and pair.implementation_entity_id:
            store_map[pair.implementation_entity_id] = pair.architecture_entity_id
    intended = architecture.model_copy(update={"interfaces": list(architecture.interfaces) + extras})
    observed = implementation.model_copy(
        update={
            "interfaces": [
                item.model_copy(update={"id": iface_map.get(item.id, item.id)}) for item in implementation.interfaces
            ],
            "components": [
                item.model_copy(update={"id": comp_map.get(item.id, item.id)}) for item in implementation.components
            ],
            "data_stores": [
                item.model_copy(update={"id": store_map.get(item.id, item.id)}) for item in implementation.data_stores
            ],
        }
    )
    return intended, observed

