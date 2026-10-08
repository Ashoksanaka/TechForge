"""Drift findings are evidence-backed mismatches between known intended and known
observed facts. The explanation describes the factual disagreement; it does not
establish exploitability or vulnerability.
"""

from __future__ import annotations

from collections.abc import Iterable
from enum import Enum
from typing import Any

from app.model.canonical import CanonicalModel
from app.model.drift import DriftFinding, DriftStatus
from app.model.enums import (
    Criticality,
    ExposureLevel,
    InterfaceType,
    PrivilegeLevel,
    SecurityStatus,
    SourceType,
)
from app.model.evidence import Evidence

_MAX_CONFIDENCE = 0.5
_ASSUMPTIONS = (
    "This is a candidate mismatch between independently evidenced intended and observed facts. "
    "It does not establish exploitation or a confirmed vulnerability."
)
_ARCH_TYPES = {SourceType.architecture}
_IMPL_TYPES = {SourceType.configuration, SourceType.source_code}


def compare_drift(intended: CanonicalModel, observed: CanonicalModel) -> list[DriftFinding]:
    intended_catalog = {item.id: item for item in intended.evidence}
    observed_catalog = {item.id: item for item in observed.evidence}
    findings: list[DriftFinding] = []
    findings.extend(_compare_interfaces(intended, observed, intended_catalog, observed_catalog))
    findings.extend(_compare_components(intended, observed, intended_catalog, observed_catalog))
    findings.extend(_compare_stores(intended, observed, intended_catalog, observed_catalog))
    findings.sort(key=lambda item: (item.entity_id, item.property_name))
    return findings


def _compare_interfaces(
    intended: CanonicalModel,
    observed: CanonicalModel,
    intended_catalog: dict[str, Evidence],
    observed_catalog: dict[str, Evidence],
) -> list[DriftFinding]:
    observed_by_id = {item.id: item for item in observed.interfaces}
    findings: list[DriftFinding] = []
    for left in intended.interfaces:
        right = observed_by_id.get(left.id)
        if right is None:
            continue
        evidence = _evidence_pair(left.evidence, right.evidence, intended_catalog, observed_catalog)
        if evidence is None:
            continue
        pairs = (
            ("protocol", left.protocol, right.protocol),
            ("encryption", _enum_value(left.encrypted), _enum_value(right.encrypted)),
            ("authentication", _enum_value(left.authenticated), _enum_value(right.authenticated)),
            ("exposure", _enum_value(left.exposure), _enum_value(right.exposure)),
            ("type", _enum_value(left.type), _enum_value(right.type)),
        )
        findings.extend(_findings_for(left.id, pairs, evidence, intended_catalog, observed_catalog))
    return findings


def _compare_components(
    intended: CanonicalModel,
    observed: CanonicalModel,
    intended_catalog: dict[str, Evidence],
    observed_catalog: dict[str, Evidence],
) -> list[DriftFinding]:
    observed_by_id = {item.id: item for item in observed.components}
    findings: list[DriftFinding] = []
    for left in intended.components:
        right = observed_by_id.get(left.id)
        if right is None:
            continue
        evidence = _evidence_pair(left.evidence, right.evidence, intended_catalog, observed_catalog)
        if evidence is None:
            continue
        pairs = (("privilege_level", _enum_value(left.privilege_level), _enum_value(right.privilege_level)),)
        findings.extend(_findings_for(left.id, pairs, evidence, intended_catalog, observed_catalog))
    return findings


def _compare_stores(
    intended: CanonicalModel,
    observed: CanonicalModel,
    intended_catalog: dict[str, Evidence],
    observed_catalog: dict[str, Evidence],
) -> list[DriftFinding]:
    observed_by_id = {item.id: item for item in observed.data_stores}
    findings: list[DriftFinding] = []
    for left in intended.data_stores:
        right = observed_by_id.get(left.id)
        if right is None:
            continue
        evidence = _evidence_pair(left.evidence, right.evidence, intended_catalog, observed_catalog)
        if evidence is None:
            continue
        pairs = (("encryption", _enum_value(left.encrypted), _enum_value(right.encrypted)),)
        findings.extend(_findings_for(left.id, pairs, evidence, intended_catalog, observed_catalog))
    return findings


def _findings_for(
    entity_id: str,
    pairs: Iterable[tuple[str, str | None, str | None]],
    evidence: tuple[str, str],
    intended_catalog: dict[str, Evidence],
    observed_catalog: dict[str, Evidence],
) -> list[DriftFinding]:
    arch_id, impl_id = evidence
    findings: list[DriftFinding] = []
    for property_name, expected, observed in pairs:
        if not _comparable(expected, observed):
            continue
        if expected == observed:
            continue
        findings.append(
            DriftFinding(
                id=f"drift_{entity_id}_{property_name}",
                entity_id=entity_id,
                property_name=property_name,
                expected=expected,
                observed=observed,
                architecture_evidence_id=arch_id,
                implementation_evidence_id=impl_id,
                severity=Criticality.unknown,
                confidence=_confidence(intended_catalog.get(arch_id), observed_catalog.get(impl_id)),
                assumptions=[_ASSUMPTIONS],
                status=DriftStatus.candidate,
                reason=_reason(property_name, expected, observed),
            )
        )
    return findings


def _reason(property_name: str, expected: str, observed: str) -> str:
    return (
        f"Architecture evidence states {property_name}={expected}, "
        f"while implementation/configuration evidence states {property_name}={observed}."
    )


def _comparable(expected: str | None, observed: str | None) -> bool:
    if expected is None or observed is None:
        return False
    if expected.strip() == "" or observed.strip() == "":
        return False
    unknowns = {"unknown"}
    if expected.lower() in unknowns or observed.lower() in unknowns:
        return False
    return True


def _enum_value(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, Enum):
        raw = value.value
        if value in {
            SecurityStatus.unknown,
            ExposureLevel.unknown,
            PrivilegeLevel.unknown,
            InterfaceType.unknown,
        }:
            return "unknown"
        return str(raw)
    return str(value)


def _evidence_pair(
    intended_ids: list[str],
    observed_ids: list[str],
    intended_catalog: dict[str, Evidence],
    observed_catalog: dict[str, Evidence],
) -> tuple[str, str] | None:
    arch = _first_matching(intended_ids, intended_catalog, _ARCH_TYPES)
    impl = _first_matching(observed_ids, observed_catalog, _IMPL_TYPES)
    if arch is None or impl is None:
        return None
    return arch, impl


def _first_matching(ids: list[str], catalog: dict[str, Evidence], allowed: set[SourceType]) -> str | None:
    for item_id in ids:
        item = catalog.get(item_id)
        if item is not None and item.source_type in allowed:
            return item_id
    return None


def _confidence(architecture: Evidence | None, implementation: Evidence | None) -> float:
    values = [item.confidence for item in (architecture, implementation) if item is not None]
    if not values:
        return 0.0
    return min(min(values), _MAX_CONFIDENCE)
