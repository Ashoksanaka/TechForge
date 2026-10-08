"""Align architecture and source-code CanonicalModels before drift comparison.

Raw entity IDs are not comparable across extractors. Alignment is deterministic
and non-fuzzy. UNKNOWN and unmatched entities are not drift.
"""

from __future__ import annotations

from typing import Any
from enum import Enum
import re

from pydantic import BaseModel, ConfigDict, Field

from app.model.canonical import CanonicalModel
from app.model.drift import DriftFinding
from app.model.entities import Component, DataStore, Interface
from app.security.drift.compare import compare_drift

_PROTOCOL_TOKENS = (
    "HTTPS",
    "HTTP",
    "MQTT",
    "UART",
    "SPI",
    "I2C",
    "JTAG",
    "GPIO",
    "DMA",
    "MMIO",
)
_NAME_NOISE = (
    "implementation",
    "service",
    "manager",
    "debug",
    "console",
    "interface",
    "probe",
)
_STORAGE_TYPES = frozenset({"flash", "eeprom", "nvm", "storage"})
_ALIGN_CONFIDENCE = {
    "exact_id": 1.0,
    "protocol_type": 0.85,
    "storage_semantics": 0.85,
    "normalized_name": 0.7,
    "explicit_binding": 0.65,
    "unmatched": 0.0,
}


class AlignmentMethod(str, Enum):
    exact_id = "exact_id"
    normalized_name = "normalized_name"
    protocol_type = "protocol_type"
    storage_semantics = "storage_semantics"
    explicit_binding = "explicit_binding"
    unmatched = "unmatched"


class AlignmentKind(str, Enum):
    component = "component"
    interface = "interface"
    datastore = "datastore"
    external_entity = "external_entity"
    flow = "flow"


class AlignmentPair(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1)
    kind: AlignmentKind
    architecture_entity_id: str | None = None
    implementation_entity_id: str | None = None
    alignment_method: AlignmentMethod
    confidence: float = Field(ge=0.0, le=1.0)
    architecture_evidence: list[str] = Field(default_factory=list)
    implementation_evidence: list[str] = Field(default_factory=list)
    binding_id: str | None = None
    binding_evidence: list[str] = Field(default_factory=list)
    rationale: str | None = None
    alignment_source: str | None = None


class AlignmentResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    matches: list[AlignmentPair] = Field(default_factory=list)
    unmatched_architecture: list[AlignmentPair] = Field(default_factory=list)
    unmatched_implementation: list[AlignmentPair] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    binding_diagnostics: list[Any] = Field(default_factory=list)


def align_canonical_models(architecture: CanonicalModel, implementation: CanonicalModel) -> AlignmentResult:
    warnings: list[str] = []
    iface_matches, iface_un_arch, iface_un_impl = _align_interfaces(
        architecture.interfaces, implementation.interfaces, warnings
    )
    comp_matches, comp_un_arch, comp_un_impl = _align_components(
        architecture.components, implementation.components, warnings
    )
    store_matches, store_un_arch, store_un_impl = _align_stores(
        architecture.data_stores, implementation.data_stores, warnings
    )
    return AlignmentResult(
        matches=_sorted_pairs(iface_matches + comp_matches + store_matches),
        unmatched_architecture=_sorted_pairs(iface_un_arch + comp_un_arch + store_un_arch),
        unmatched_implementation=_sorted_pairs(iface_un_impl + comp_un_impl + store_un_impl),
        warnings=sorted(set(warnings)),
    )


def compare_aligned_drift(architecture: CanonicalModel, implementation: CanonicalModel) -> list[DriftFinding]:
    alignment = align_canonical_models(architecture, implementation)
    remapped = remap_implementation(implementation, alignment)
    from app.security.drift.provenance import attach_alignment_provenance

    return attach_alignment_provenance(compare_drift(architecture, remapped), alignment)


def align_and_compare(
    architecture: CanonicalModel,
    implementation: CanonicalModel,
    identity_bindings: list | None = None,
    extra_implementation_ids: set[str] | None = None,
    binding_artifact_name: str = "observed.json",
) -> tuple[AlignmentResult, list[DriftFinding]]:
    alignment = align_canonical_models(architecture, implementation)
    if identity_bindings:
        from app.security.drift.identity_binding_alignment import apply_identity_bindings

        alignment = apply_identity_bindings(
            alignment,
            identity_bindings,
            architecture,
            implementation,
            extra_implementation_ids=extra_implementation_ids,
            artifact_name=binding_artifact_name,
        )
    remapped = remap_implementation(implementation, alignment)
    from app.security.drift.provenance import attach_alignment_provenance

    findings = attach_alignment_provenance(compare_drift(architecture, remapped), alignment)
    return alignment, findings


def remap_implementation(implementation: CanonicalModel, alignment: AlignmentResult) -> CanonicalModel:
    iface_map = _id_map(alignment, AlignmentKind.interface)
    comp_map = _id_map(alignment, AlignmentKind.component)
    store_map = _id_map(alignment, AlignmentKind.datastore)
    return implementation.model_copy(
        update={
            "interfaces": [item.model_copy(update={"id": iface_map.get(item.id, item.id)}) for item in implementation.interfaces],
            "components": [item.model_copy(update={"id": comp_map.get(item.id, item.id)}) for item in implementation.components],
            "data_stores": [item.model_copy(update={"id": store_map.get(item.id, item.id)}) for item in implementation.data_stores],
        }
    )


def _id_map(alignment: AlignmentResult, kind: AlignmentKind) -> dict[str, str]:
    mapping: dict[str, str] = {}
    for pair in alignment.matches:
        if pair.kind is kind and pair.architecture_entity_id and pair.implementation_entity_id:
            mapping[pair.implementation_entity_id] = pair.architecture_entity_id
    return mapping


def _align_interfaces(
    intended: list[Interface], observed: list[Interface], warnings: list[str]
) -> tuple[list[AlignmentPair], list[AlignmentPair], list[AlignmentPair]]:
    def protocol_type_key(item: Interface) -> tuple[str, str] | None:
        protocol = _canonical_protocol(item.protocol)
        if not protocol:
            return None
        return protocol, item.type.value

    return _align_entities(
        AlignmentKind.interface,
        intended,
        observed,
        warnings,
        extra_methods=(
            ("protocol_type", protocol_type_key),
        ),
    )


def _align_components(
    intended: list[Component], observed: list[Component], warnings: list[str]
) -> tuple[list[AlignmentPair], list[AlignmentPair], list[AlignmentPair]]:
    return _align_entities(AlignmentKind.component, intended, observed, warnings, extra_methods=())


def _align_stores(
    intended: list[DataStore], observed: list[DataStore], warnings: list[str]
) -> tuple[list[AlignmentPair], list[AlignmentPair], list[AlignmentPair]]:
    return _align_entities(
        AlignmentKind.datastore,
        intended,
        observed,
        warnings,
        extra_methods=(("storage_semantics", _storage_key),),
    )


def _align_entities(
    kind: AlignmentKind,
    intended: list,
    observed: list,
    warnings: list[str],
    extra_methods: tuple[tuple[str, object], ...],
) -> tuple[list[AlignmentPair], list[AlignmentPair], list[AlignmentPair]]:
    used: set[str] = set()
    matches: list[AlignmentPair] = []
    unmatched_arch: list[AlignmentPair] = []
    by_id = {item.id: item for item in observed}
    for left in sorted(intended, key=lambda item: item.id):
        right = None
        method = AlignmentMethod.unmatched
        candidate = by_id.get(left.id)
        if candidate is not None and candidate.id not in used:
            right = candidate
            method = AlignmentMethod.exact_id
        if right is None:
            for method_name, key_fn in extra_methods:
                right = _unique_by_key(left, observed, used, key_fn, warnings, kind, method_name)
                if right is not None:
                    method = AlignmentMethod(method_name)
                    break
        if right is None:
            right = _unique_by_key(left, observed, used, lambda item: _normalize_name(item.name), warnings, kind, "normalized_name")
            if right is not None:
                method = AlignmentMethod.normalized_name
        if right is None:
            unmatched_arch.append(_pair(kind, AlignmentMethod.unmatched, left, None))
            continue
        used.add(right.id)
        matches.append(_pair(kind, method, left, right))
    unmatched_impl = [
        _pair(kind, AlignmentMethod.unmatched, None, item)
        for item in sorted(observed, key=lambda item: item.id)
        if item.id not in used
    ]
    return matches, unmatched_arch, unmatched_impl


def _unique_by_key(left, observed, used: set[str], key_fn, warnings: list[str], kind: AlignmentKind, method_name: str):
    left_key = key_fn(left)
    if not left_key:
        return None
    candidates = [item for item in observed if item.id not in used and key_fn(item) == left_key]
    if len(candidates) == 1:
        return candidates[0]
    if len(candidates) > 1:
        warnings.append(f"ambiguous {method_name} alignment for {kind.value} {left.id}")
    return None


def _pair(kind: AlignmentKind, method: AlignmentMethod, left, right) -> AlignmentPair:
    arch_id = left.id if left is not None else None
    impl_id = right.id if right is not None else None
    token = arch_id or "none"
    other = impl_id or "none"
    return AlignmentPair(
        id=f"align_{kind.value}_{token}_{other}",
        kind=kind,
        architecture_entity_id=arch_id,
        implementation_entity_id=impl_id,
        alignment_method=method,
        confidence=_ALIGN_CONFIDENCE[method.value],
        architecture_evidence=list(left.evidence) if left is not None else [],
        implementation_evidence=list(right.evidence) if right is not None else [],
    )


def _canonical_protocol(value: str | None) -> str | None:
    if value is None:
        return None
    text = value.strip().upper()
    return text or None


def _storage_key(store: DataStore) -> str | None:
    kind = (store.type or "").strip().lower()
    if kind in _STORAGE_TYPES:
        return "flash" if kind in {"flash", "eeprom", "nvm"} else kind
    name = (store.name or "").lower()
    if "flash" in name or "eeprom" in name or "nvm" in name:
        return "flash"
    return None


def _normalize_name(name: str) -> str | None:
    text = name.lower()
    for token in _PROTOCOL_TOKENS:
        text = re.sub(rf"\b{re.escape(token.lower())}\b", " ", text)
    for token in _NAME_NOISE:
        text = re.sub(rf"\b{re.escape(token)}\b", " ", text)
    compact = re.sub(r"[^a-z0-9]+", "", text)
    return compact or None


def _sorted_pairs(pairs: list[AlignmentPair]) -> list[AlignmentPair]:
    return sorted(pairs, key=lambda item: (item.kind.value, item.id))
