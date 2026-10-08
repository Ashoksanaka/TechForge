"""Convert validated IdentityBinding records into alignment candidates.

This is an explicit-evidence overlay, not a smarter matcher. It does not infer
identity from names, protocols, ports, files, namespaces, embeddings, or LLMs.
"""

from __future__ import annotations

from collections import Counter
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from app.extraction.configuration import IdentityBinding, identity_binding_evidence
from app.model.canonical import CanonicalModel
from app.security.drift.source_alignment import (
    AlignmentKind,
    AlignmentMethod,
    AlignmentPair,
    AlignmentResult,
)

BindingClassification = Literal[
    "ACCEPTED_EXPLICIT_BINDING",
    "AMBIGUOUS_BINDING",
    "UNRESOLVED_ENTITY",
    "CONFLICTING_BINDING",
    "CORROBORATING_BINDING",
]
_EXPLICIT_CONFIDENCE = 0.65
_RATIONALE = "explicit configuration identity binding (architecture_entity_id ↔ implementation_entity_id)"


class BindingDiagnostic(BaseModel):
    model_config = ConfigDict(extra="forbid")

    binding_id: str
    architecture_entity_id: str
    implementation_entity_id: str
    classification: BindingClassification
    rationale: str
    evidence_ids: list[str] = Field(default_factory=list)
    provenance: str
    alignment_source: str = "explicit_configuration_binding"


def extra_ids_from_source_ir(ir: object) -> set[str]:
    ids: set[str] = set()
    for name in (
        "functions",
        "structural_units",
        "interface_indicators",
        "peripheral_operations",
        "network_operations",
        "storage_operations",
    ):
        for item in getattr(ir, name, []) or []:
            entity_id = getattr(item, "id", None)
            if entity_id:
                ids.add(entity_id)
    return ids


def architecture_entity_index(model: CanonicalModel) -> dict[str, AlignmentKind]:
    index: dict[str, AlignmentKind] = {}
    for item in model.components:
        index[item.id] = AlignmentKind.component
    for item in model.interfaces:
        index[item.id] = AlignmentKind.interface
    for item in model.data_stores:
        index[item.id] = AlignmentKind.datastore
    for item in model.external_entities:
        index[item.id] = AlignmentKind.external_entity
    for item in model.data_flows:
        index[item.id] = AlignmentKind.flow
    return index


def implementation_entity_ids(model: CanonicalModel, extra_ids: set[str] | None = None) -> set[str]:
    ids = set(architecture_entity_index(model))
    if extra_ids:
        ids |= {item for item in extra_ids if item}
    return ids


def apply_identity_bindings(
    baseline: AlignmentResult,
    bindings: list[IdentityBinding] | None,
    architecture: CanonicalModel,
    implementation: CanonicalModel,
    *,
    extra_implementation_ids: set[str] | None = None,
    artifact_name: str = "observed.json",
) -> AlignmentResult:
    """Apply explicit bindings below L1/L2. Empty/None bindings leave baseline matches unchanged."""
    if not bindings:
        return baseline.model_copy(update={"binding_diagnostics": []})
    arch_index = architecture_entity_index(architecture)
    impl_ids = implementation_entity_ids(implementation, extra_implementation_ids)
    l1_arch = {
        pair.architecture_entity_id: pair
        for pair in baseline.matches
        if pair.architecture_entity_id and pair.implementation_entity_id
    }
    l1_impl = {
        pair.implementation_entity_id: pair
        for pair in baseline.matches
        if pair.architecture_entity_id and pair.implementation_entity_id
    }
    arch_counts = Counter(item.architecture_entity_id for item in bindings)
    impl_counts = Counter(item.implementation_entity_id for item in bindings)
    diagnostics: list[BindingDiagnostic] = []
    accepted_pairs: list[AlignmentPair] = []
    corroborating_updates: dict[str, AlignmentPair] = {pair.id: pair.model_copy() for pair in baseline.matches}

    for index, binding in enumerate(bindings):
        evid = identity_binding_evidence(binding, artifact_name, index)
        provenance = f"{evid.source_type.value}/{evid.extraction_method.value} {evid.excerpt}"
        classification, rationale = _classify(binding, arch_index, impl_ids, arch_counts, impl_counts, l1_arch, l1_impl)
        diagnostics.append(
            BindingDiagnostic(
                binding_id=binding.id,
                architecture_entity_id=binding.architecture_entity_id,
                implementation_entity_id=binding.implementation_entity_id,
                classification=classification,
                rationale=rationale,
                evidence_ids=list(binding.evidence) or [evid.id],
                provenance=provenance,
            )
        )
        if classification == "CORROBORATING_BINDING":
            existing = l1_arch[binding.architecture_entity_id]
            updated = corroborating_updates[existing.id]
            extra = list(dict.fromkeys(list(updated.binding_evidence) + list(binding.evidence)))
            corroborating_updates[existing.id] = updated.model_copy(
                update={
                    "binding_id": binding.id,
                    "binding_evidence": extra,
                    "rationale": "L1/L2 match corroborated by explicit configuration identity binding",
                }
            )
        elif classification == "ACCEPTED_EXPLICIT_BINDING":
            kind = arch_index[binding.architecture_entity_id]
            arch_entity = _lookup(architecture, binding.architecture_entity_id)
            impl_entity = _lookup(implementation, binding.implementation_entity_id)
            accepted_pairs.append(
                AlignmentPair(
                    id=f"align_{kind.value}_bind_{binding.id}",
                    kind=kind,
                    architecture_entity_id=binding.architecture_entity_id,
                    implementation_entity_id=binding.implementation_entity_id,
                    alignment_method=AlignmentMethod.explicit_binding,
                    confidence=_EXPLICIT_CONFIDENCE,
                    architecture_evidence=list(getattr(arch_entity, "evidence", []) or []),
                    implementation_evidence=list(getattr(impl_entity, "evidence", []) or []),
                    binding_id=binding.id,
                    binding_evidence=list(binding.evidence),
                    rationale=_RATIONALE,
                    alignment_source="explicit_configuration_binding",
                )
            )

    accepted_arch = {pair.architecture_entity_id for pair in accepted_pairs}
    accepted_impl = {pair.implementation_entity_id for pair in accepted_pairs}
    matches = [corroborating_updates[pair.id] for pair in baseline.matches] + accepted_pairs
    unmatched_architecture = [
        pair
        for pair in baseline.unmatched_architecture
        if pair.architecture_entity_id not in accepted_arch
    ]
    unmatched_implementation = [
        pair
        for pair in baseline.unmatched_implementation
        if pair.implementation_entity_id not in accepted_impl
    ]
    warnings = list(baseline.warnings)
    for item in diagnostics:
        if item.classification != "ACCEPTED_EXPLICIT_BINDING":
            warnings.append(f"identity binding {item.binding_id}: {item.classification}")
    return AlignmentResult(
        matches=_sorted_pairs(matches),
        unmatched_architecture=_sorted_pairs(unmatched_architecture),
        unmatched_implementation=_sorted_pairs(unmatched_implementation),
        warnings=sorted(set(warnings)),
        binding_diagnostics=sorted(diagnostics, key=lambda item: item.binding_id),
    )


def _classify(
    binding: IdentityBinding,
    arch_index: dict[str, AlignmentKind],
    impl_ids: set[str],
    arch_counts: Counter,
    impl_counts: Counter,
    l1_arch: dict[str, AlignmentPair],
    l1_impl: dict[str, AlignmentPair],
) -> tuple[BindingClassification, str]:
    arch = binding.architecture_entity_id
    impl = binding.implementation_entity_id
    if arch not in arch_index or impl not in impl_ids:
        return "UNRESOLVED_ENTITY", "architecture or implementation entity ID is not in the entity index"
    if arch_counts[arch] > 1 or impl_counts[impl] > 1:
        return "AMBIGUOUS_BINDING", "1:n or n:1 identity bindings are not auto-resolved"
    if arch in l1_arch:
        existing = l1_arch[arch]
        if existing.implementation_entity_id == impl:
            return "CORROBORATING_BINDING", "explicit binding agrees with an existing L1/L2 match"
        return "CONFLICTING_BINDING", "explicit binding disagrees with an existing L1/L2 architecture match"
    if impl in l1_impl:
        return "CONFLICTING_BINDING", "implementation entity already has an L1/L2 correspondence"
    return "ACCEPTED_EXPLICIT_BINDING", _RATIONALE


def _lookup(model: CanonicalModel, entity_id: str):
    for collection in (
        model.components,
        model.interfaces,
        model.data_stores,
        model.external_entities,
        model.data_flows,
    ):
        for item in collection:
            if item.id == entity_id:
                return item
    return None


def _sorted_pairs(pairs: list[AlignmentPair]) -> list[AlignmentPair]:
    return sorted(pairs, key=lambda item: (item.kind.value, item.id))
