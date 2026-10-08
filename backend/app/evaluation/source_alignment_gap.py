"""Task 1.83: measure the Task 1.82 alignment boundary. Evaluation only.

Does not change matching rules, compare_drift, or extractors.
Not a quality score and not a vulnerability assessment.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from app.evaluation.project_evaluation import evaluate_project_scenario
from app.evaluation.source_alignment_evaluation import _embedded_probe, _gateway_architecture, _results_dir
from app.model.canonical import CanonicalModel
from app.model.drift import DriftFinding
from app.model.enums import InterfaceType
from app.security.drift.compare import _enum_value
from app.security.drift.source_alignment import AlignmentKind, AlignmentPair, AlignmentResult, align_and_compare
from app.security.drift.source_cases import architecture_evidence, interface, model, source_evidence, store

SCHEMA_VERSION = "source_alignment_gap_v1"
ClaimBasis = Literal["measured", "inferred_from_artifact_structure", "not_evaluated"]
UnmatchedReason = Literal[
    "representation_mismatch",
    "missing_in_other_artifact",
    "insufficient_explicit_semantics",
    "different_granularity",
    "unsupported_entity_type",
    "ambiguous",
    "not_classifiable",
]
DriftObs = Literal[
    "no_drift_observable",
    "drift_observable",
    "unknown_on_source",
    "unknown_on_architecture",
    "unknown_both",
]
_INTERFACE_PROPERTIES = ("protocol", "type", "authentication", "encryption", "exposure")
_COMPONENT_PROPERTIES = ("privilege_level",)
_STORE_PROPERTIES = ("encryption",)
_PROTOCOL_RE = re.compile(r"\b(HTTPS|HTTP|MQTT|UART|SPI|I2C|JTAG|GPIO|DMA|MMIO)\b", re.IGNORECASE)


class CoverageCounts(BaseModel):
    model_config = ConfigDict(extra="forbid")

    components: int
    interfaces: int
    datastores: int
    flows: int
    matched_components: int
    matched_interfaces: int
    matched_datastores: int
    matched_flows: int
    unmatched_components: int
    unmatched_interfaces: int
    unmatched_datastores: int
    unmatched_flows: int
    component_alignment_rate: float | None
    interface_alignment_rate: float | None
    datastore_alignment_rate: float | None
    flow_alignment_rate: float | None
    overall_entity_alignment_rate: float | None


class UnmatchedClassification(BaseModel):
    model_config = ConfigDict(extra="forbid")

    side: Literal["architecture", "implementation"]
    kind: str
    entity_id: str
    name: str
    reason: UnmatchedReason
    basis: ClaimBasis
    evidence: list[str] = Field(default_factory=list)


class PropertyComparabilityRow(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: str
    architecture_entity_id: str
    implementation_entity_id: str
    property_name: str
    architecture_value: str | None
    implementation_value: str | None
    known_architecture: bool
    known_source: bool
    comparable: bool
    observability: DriftObs
    basis: ClaimBasis = "measured"


class PropertyTotals(BaseModel):
    model_config = ConfigDict(extra="forbid")

    known_architecture_only: int
    known_source_only: int
    known_both: int
    unknown_both: int
    contradiction_capable_pairs: int
    comparable_property_pairs: int
    unknown_property_pairs: int
    unmatched_entity_properties: int


class SyntheticCaseRow(BaseModel):
    model_config = ConfigDict(extra="forbid")

    case_id: str
    expected: str
    actual_methods: list[str] = Field(default_factory=list)
    unmatched_reasons: list[str] = Field(default_factory=list)
    passed: bool
    notes: str


class ResearchAnswer(BaseModel):
    model_config = ConfigDict(extra="forbid")

    question: str
    answer: str
    basis: ClaimBasis


class SourceAlignmentGapReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    generated_at: str
    architecture_coverage: CoverageCounts
    source_coverage: CoverageCounts
    unmatched: list[UnmatchedClassification]
    property_rows: list[PropertyComparabilityRow]
    property_totals: PropertyTotals
    drift_findings: int
    gateway_matched: list[str]
    synthetic_cases: list[SyntheticCaseRow]
    research_answers: list[ResearchAnswer]
    repeatable: bool
    notes: list[str] = Field(default_factory=list)


def evaluate_source_alignment_gap() -> SourceAlignmentGapReport:
    first = _analyze_pair(_gateway_architecture(), _embedded_probe())
    second = _analyze_pair(_gateway_architecture(), _embedded_probe())
    left = first.model_dump(mode="json")
    right = second.model_dump(mode="json")
    left.pop("generated_at")
    right.pop("generated_at")
    first.repeatable = left == right
    first.generated_at = _stamp()
    return first


def write_artifacts(report: SourceAlignmentGapReport, directory: Path | None = None) -> tuple[Path, Path]:
    directory = directory or _results_dir()
    directory.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    json_path = directory / f"source_alignment_gap_{stamp}.json"
    md_path = directory / f"source_alignment_gap_{stamp}_summary.md"
    json_path.write_text(json.dumps(report.model_dump(mode="json"), indent=2) + "\n")
    md_path.write_text(format_summary(report))
    return json_path, md_path


def format_summary(report: SourceAlignmentGapReport) -> str:
    arch = report.architecture_coverage
    src = report.source_coverage
    totals = report.property_totals
    lines = [
        "# Source alignment gap analysis",
        "",
        f"schema={report.schema_version}",
        f"repeatable={report.repeatable}",
        "",
        "## 1. Executive findings",
        "",
        f"Architecture C+I+DS alignment rate={arch.overall_entity_alignment_rate}.",
        f"Source C+I+DS alignment rate={src.overall_entity_alignment_rate}.",
        f"Comparable property pairs={totals.comparable_property_pairs}.",
        f"Unknown property pairs={totals.unknown_property_pairs}.",
        f"Unmatched entity properties={totals.unmatched_entity_properties}.",
        f"Drift findings emitted by Task 1.82={report.drift_findings}.",
        "Unmatched entities and UNKNOWN properties are not evidence of insecurity.",
        "",
        "## 2. Entity alignment coverage",
        "",
        (
            f"Architecture C/I/DS/F={arch.components}/{arch.interfaces}/{arch.datastores}/{arch.flows} "
            f"matched={arch.matched_components}/{arch.matched_interfaces}/{arch.matched_datastores}/{arch.matched_flows}"
        ),
        (
            f"Source C/I/DS/F={src.components}/{src.interfaces}/{src.datastores}/{src.flows} "
            f"matched={src.matched_components}/{src.matched_interfaces}/{src.matched_datastores}/{src.matched_flows}"
        ),
        "",
        "## 3-5. Unmatched classifications",
        "",
    ]
    for item in report.unmatched:
        lines.append(f"- {item.side} {item.kind} {item.name} ({item.entity_id}): {item.reason} [{item.basis}]")
    lines.extend(
        [
            "",
            "## 6. Property comparability",
            "",
            f"known_architecture_only={totals.known_architecture_only}",
            f"known_source_only={totals.known_source_only}",
            f"known_both={totals.known_both}",
            f"unknown_both={totals.unknown_both}",
            f"contradiction_capable_pairs={totals.contradiction_capable_pairs}",
            "",
            "## 7. Drift observability",
            "",
        ]
    )
    obs: dict[str, int] = {}
    for row in report.property_rows:
        obs[row.observability] = obs.get(row.observability, 0) + 1
    for key, value in sorted(obs.items()):
        lines.append(f"- {key}={value}")
    lines.extend(["", "## 8. Gateway matched", ""])
    lines.extend(f"- {name}" for name in report.gateway_matched)
    lines.extend(["", "## 9. Synthetic cases", ""])
    for row in report.synthetic_cases:
        lines.append(f"- {row.case_id}: expected={row.expected} actual={row.actual_methods} passed={row.passed}")
    lines.extend(["", "## 10. Limitations", ""])
    lines.extend(f"- {note}" for note in report.notes)
    lines.extend(["", "## 11. Research answers", ""])
    for item in report.research_answers:
        lines.append(f"- {item.question} [{item.basis}] {item.answer}")
    lines.append("")
    return "\n".join(lines)


def _analyze_pair(architecture: CanonicalModel, implementation: CanonicalModel) -> SourceAlignmentGapReport:
    alignment, findings = align_and_compare(architecture, implementation)
    unmatched = _classify_unmatched(architecture, implementation, alignment)
    property_rows = _property_rows(architecture, implementation, alignment)
    totals = _property_totals(architecture, implementation, alignment, property_rows)
    return SourceAlignmentGapReport(
        generated_at=_stamp(),
        architecture_coverage=_coverage(architecture, alignment, "architecture"),
        source_coverage=_coverage(implementation, alignment, "implementation"),
        unmatched=unmatched,
        property_rows=property_rows,
        property_totals=totals,
        drift_findings=len(findings),
        gateway_matched=_gateway_matched_labels(architecture, alignment),
        synthetic_cases=[_synthetic_case(case_id) for case_id in ("A", "B", "C", "D", "E", "F")],
        research_answers=_research_answers(
            _coverage(architecture, alignment, "architecture"),
            _coverage(implementation, alignment, "implementation"),
            unmatched,
            totals,
            findings,
        ),
        repeatable=False,
        notes=[
            "Deterministic alignment is intentionally conservative.",
            "Unmatched entities and UNKNOWN properties reduce drift observability, but they are not themselves evidence of insecurity.",
            "Flows are outside Task 1.82 matching (unsupported_entity_type).",
            "HTTP/HTTPS cannot align to MQTT; that is an alignment limitation, not a vulnerability.",
            "This evaluation does not change matching rules and does not compute a quality score.",
        ],
    )


def _coverage(model: CanonicalModel, alignment: AlignmentResult, side: str) -> CoverageCounts:
    matched_ids = _matched_ids(alignment, side)
    c_m = sum(1 for item in model.components if item.id in matched_ids)
    i_m = sum(1 for item in model.interfaces if item.id in matched_ids)
    d_m = sum(1 for item in model.data_stores if item.id in matched_ids)
    totals = (len(model.components), len(model.interfaces), len(model.data_stores), len(model.data_flows))
    aligned_total = totals[0] + totals[1] + totals[2]
    return CoverageCounts(
        components=totals[0],
        interfaces=totals[1],
        datastores=totals[2],
        flows=totals[3],
        matched_components=c_m,
        matched_interfaces=i_m,
        matched_datastores=d_m,
        matched_flows=0,
        unmatched_components=totals[0] - c_m,
        unmatched_interfaces=totals[1] - i_m,
        unmatched_datastores=totals[2] - d_m,
        unmatched_flows=totals[3],
        component_alignment_rate=_rate(c_m, totals[0]),
        interface_alignment_rate=_rate(i_m, totals[1]),
        datastore_alignment_rate=_rate(d_m, totals[2]),
        flow_alignment_rate=_rate(0, totals[3]),
        overall_entity_alignment_rate=_rate(c_m + i_m + d_m, aligned_total),
    )


def _matched_ids(alignment: AlignmentResult, side: str) -> set[str]:
    ids: set[str] = set()
    for pair in alignment.matches:
        if side == "architecture" and pair.architecture_entity_id:
            ids.add(pair.architecture_entity_id)
        if side == "implementation" and pair.implementation_entity_id:
            ids.add(pair.implementation_entity_id)
    return ids


def _classify_unmatched(
    architecture: CanonicalModel, implementation: CanonicalModel, alignment: AlignmentResult
) -> list[UnmatchedClassification]:
    rows: list[UnmatchedClassification] = []
    index = _Index(architecture, implementation, alignment)
    for pair in alignment.unmatched_architecture:
        rows.append(_classify_one("architecture", pair, index.arch_entity(pair), index))
    for pair in alignment.unmatched_implementation:
        rows.append(_classify_one("implementation", pair, index.impl_entity(pair), index))
    for side, model in (("architecture", architecture), ("implementation", implementation)):
        for flow in model.data_flows:
            rows.append(
                UnmatchedClassification(
                    side=side,  # type: ignore[arg-type]
                    kind="data_flow",
                    entity_id=flow.id,
                    name=f"{flow.protocol or ''} {flow.data or ''}".strip() or flow.id,
                    reason="unsupported_entity_type",
                    basis="measured",
                    evidence=[flow.id, "Task 1.82 does not align data flows"],
                )
            )
    return sorted(rows, key=lambda item: (item.side, item.kind, item.entity_id))


def _classify_one(side: str, pair: AlignmentPair, entity: Any, index: "_Index") -> UnmatchedClassification:
    name = getattr(entity, "name", pair.id) if entity is not None else pair.id
    entity_id = pair.architecture_entity_id or pair.implementation_entity_id or pair.id
    kind = pair.kind.value
    other = "implementation" if side == "architecture" else "architecture"
    tokens = _semantic_tokens(entity) if entity is not None else set()
    evidence = [entity_id]
    if index.ambiguous(kind, entity):
        return _row(side, kind, entity_id, name, "ambiguous", "measured", evidence + index.warnings)
    if kind == "interface" and not _canonical_protocol(getattr(entity, "protocol", None)) and not tokens:
        return _row(side, kind, entity_id, name, "insufficient_explicit_semantics", "measured", evidence + ["no protocol token"])
    if tokens and tokens <= index.matched_tokens:
        return _row(
            side,
            kind,
            entity_id,
            name,
            "different_granularity",
            "inferred_from_artifact_structure",
            evidence + sorted(tokens) + ["same protocol already matched as another entity kind"],
        )
    if tokens and tokens & index.flow_tokens(other):
        return _row(
            side,
            kind,
            entity_id,
            name,
            "representation_mismatch",
            "inferred_from_artifact_structure",
            evidence + sorted(tokens & index.flow_tokens(other)) + ["protocol present on other artifact data flow"],
        )
    if kind == "component" and index.software_granularity_gap():
        ctype = getattr(entity, "type", None)
        if ctype is not None and getattr(ctype, "value", None) == "software":
            return _row(
                side,
                kind,
                entity_id,
                name,
                "different_granularity",
                "inferred_from_artifact_structure",
                evidence + ["software component count differs across artifacts"],
            )
    if tokens and not (tokens & index.all_tokens(other)):
        return _row(
            side,
            kind,
            entity_id,
            name,
            "missing_in_other_artifact",
            "inferred_from_artifact_structure",
            evidence + sorted(tokens) + [f"token absent from {other}"],
        )
    if not tokens and not index.name_in_other(name, other):
        return _row(
            side,
            kind,
            entity_id,
            name,
            "missing_in_other_artifact",
            "inferred_from_artifact_structure",
            evidence + [f"name {name} not present on {other}"],
        )
    return _row(side, kind, entity_id, name, "not_classifiable", "not_evaluated", evidence)


def _row(side, kind, entity_id, name, reason, basis, evidence) -> UnmatchedClassification:
    return UnmatchedClassification(
        side=side,
        kind=kind,
        entity_id=entity_id,
        name=name,
        reason=reason,
        basis=basis,
        evidence=evidence,
    )


def _property_rows(
    architecture: CanonicalModel, implementation: CanonicalModel, alignment: AlignmentResult
) -> list[PropertyComparabilityRow]:
    arch_ifaces = {item.id: item for item in architecture.interfaces}
    src_ifaces = {item.id: item for item in implementation.interfaces}
    arch_comps = {item.id: item for item in architecture.components}
    src_comps = {item.id: item for item in implementation.components}
    arch_stores = {item.id: item for item in architecture.data_stores}
    src_stores = {item.id: item for item in implementation.data_stores}
    rows: list[PropertyComparabilityRow] = []
    for pair in alignment.matches:
        if pair.kind is AlignmentKind.interface:
            left = arch_ifaces[pair.architecture_entity_id or ""]
            right = src_ifaces[pair.implementation_entity_id or ""]
            values = {
                "protocol": (left.protocol, right.protocol),
                "type": (_enum_value(left.type), _enum_value(right.type)),
                "authentication": (_enum_value(left.authenticated), _enum_value(right.authenticated)),
                "encryption": (_enum_value(left.encrypted), _enum_value(right.encrypted)),
                "exposure": (_enum_value(left.exposure), _enum_value(right.exposure)),
            }
            rows.extend(_rows_for("interface", pair, values))
        elif pair.kind is AlignmentKind.component:
            left = arch_comps[pair.architecture_entity_id or ""]
            right = src_comps[pair.implementation_entity_id or ""]
            rows.extend(
                _rows_for(
                    "component",
                    pair,
                    {"privilege_level": (_enum_value(left.privilege_level), _enum_value(right.privilege_level))},
                )
            )
        elif pair.kind is AlignmentKind.datastore:
            left = arch_stores[pair.architecture_entity_id or ""]
            right = src_stores[pair.implementation_entity_id or ""]
            rows.extend(_rows_for("datastore", pair, {"encryption": (_enum_value(left.encrypted), _enum_value(right.encrypted))}))
    return rows


def _rows_for(kind: str, pair: AlignmentPair, values: dict[str, tuple[str | None, str | None]]) -> list[PropertyComparabilityRow]:
    rows: list[PropertyComparabilityRow] = []
    for property_name, (expected, observed) in values.items():
        known_a = _known(expected)
        known_s = _known(observed)
        comparable = known_a and known_s
        if comparable:
            obs: DriftObs = "drift_observable" if expected != observed else "no_drift_observable"
        elif not known_a and not known_s:
            obs = "unknown_both"
        elif not known_s:
            obs = "unknown_on_source"
        else:
            obs = "unknown_on_architecture"
        rows.append(
            PropertyComparabilityRow(
                kind=kind,
                architecture_entity_id=pair.architecture_entity_id or "",
                implementation_entity_id=pair.implementation_entity_id or "",
                property_name=property_name,
                architecture_value=expected,
                implementation_value=observed,
                known_architecture=known_a,
                known_source=known_s,
                comparable=comparable,
                observability=obs,
            )
        )
    return rows


def _property_totals(
    architecture: CanonicalModel,
    implementation: CanonicalModel,
    alignment: AlignmentResult,
    rows: list[PropertyComparabilityRow],
) -> PropertyTotals:
    known_a_only = sum(1 for row in rows if row.known_architecture and not row.known_source)
    known_s_only = sum(1 for row in rows if row.known_source and not row.known_architecture)
    known_both = sum(1 for row in rows if row.known_architecture and row.known_source)
    unknown_both = sum(1 for row in rows if not row.known_architecture and not row.known_source)
    unmatched_props = 0
    matched_arch = _matched_ids(alignment, "architecture")
    matched_impl = _matched_ids(alignment, "implementation")
    for item in architecture.interfaces:
        if item.id not in matched_arch:
            unmatched_props += len(_INTERFACE_PROPERTIES)
    for item in architecture.components:
        if item.id not in matched_arch:
            unmatched_props += len(_COMPONENT_PROPERTIES)
    for item in architecture.data_stores:
        if item.id not in matched_arch:
            unmatched_props += len(_STORE_PROPERTIES)
    for item in implementation.interfaces:
        if item.id not in matched_impl:
            unmatched_props += len(_INTERFACE_PROPERTIES)
    for item in implementation.components:
        if item.id not in matched_impl:
            unmatched_props += len(_COMPONENT_PROPERTIES)
    for item in implementation.data_stores:
        if item.id not in matched_impl:
            unmatched_props += len(_STORE_PROPERTIES)
    return PropertyTotals(
        known_architecture_only=known_a_only,
        known_source_only=known_s_only,
        known_both=known_both,
        unknown_both=unknown_both,
        contradiction_capable_pairs=known_both,
        comparable_property_pairs=known_both,
        unknown_property_pairs=known_a_only + known_s_only + unknown_both,
        unmatched_entity_properties=unmatched_props,
    )


def _gateway_matched_labels(architecture: CanonicalModel, alignment: AlignmentResult) -> list[str]:
    labels: list[str] = []
    ifaces = {item.id: item for item in architecture.interfaces}
    stores = {item.id: item for item in architecture.data_stores}
    for pair in alignment.matches:
        if pair.kind is AlignmentKind.interface:
            iface = ifaces.get(pair.architecture_entity_id or "")
            labels.append((iface.protocol or iface.name) if iface else pair.architecture_entity_id or "")
        elif pair.kind is AlignmentKind.datastore:
            store_item = stores.get(pair.architecture_entity_id or "")
            labels.append("Flash" if store_item else pair.architecture_entity_id or "")
        elif pair.kind is AlignmentKind.component:
            labels.append(pair.architecture_entity_id or "")
    return sorted(labels)


def _research_answers(
    arch: CoverageCounts,
    src: CoverageCounts,
    unmatched: list[UnmatchedClassification],
    totals: PropertyTotals,
    findings: list[DriftFinding],
) -> list[ResearchAnswer]:
    representation = [item.entity_id for item in unmatched if item.reason in {"representation_mismatch", "different_granularity"}]
    missing = [item.entity_id for item in unmatched if item.reason == "missing_in_other_artifact"]
    matched_props = totals.comparable_property_pairs + totals.unknown_property_pairs
    return [
        ResearchAnswer(
            question="RQ1",
            answer=(
                f"Architecture C+I+DS alignment rate={arch.overall_entity_alignment_rate}; "
                f"source C+I+DS alignment rate={src.overall_entity_alignment_rate}."
            ),
            basis="measured",
        ),
        ResearchAnswer(
            question="RQ2",
            answer=f"Representation/granularity unmatched entity IDs={representation}.",
            basis="inferred_from_artifact_structure",
        ),
        ResearchAnswer(
            question="RQ3",
            answer=f"Missing-in-other-artifact entity IDs={missing}.",
            basis="inferred_from_artifact_structure",
        ),
        ResearchAnswer(
            question="RQ4",
            answer=f"Comparable matched property fraction={_rate(totals.comparable_property_pairs, matched_props)} ({totals.comparable_property_pairs}/{matched_props}).",
            basis="measured",
        ),
        ResearchAnswer(
            question="RQ5",
            answer=(
                f"comparable_property_pairs={totals.comparable_property_pairs}; "
                f"Task 1.82 drift findings={len(findings)}; "
                f"unknown_property_pairs={totals.unknown_property_pairs}; "
                f"unmatched_entity_properties={totals.unmatched_entity_properties}."
            ),
            basis="measured",
        ),
    ]


def _synthetic_case(case_id: str) -> SyntheticCaseRow:
    intended, observed, expected = _synthetic_models(case_id)
    alignment, _findings = align_and_compare(intended, observed)
    methods = [item.alignment_method.value for item in alignment.matches]
    unmatched = _classify_unmatched(intended, observed, alignment)
    reasons = sorted({item.reason for item in unmatched if item.kind != "data_flow"})
    if case_id == "A":
        passed = methods == ["normalized_name"]
        note = "Same protocol, different IDs/types, same normalized name."
    elif case_id == "B":
        passed = methods == ["protocol_type"]
        note = "Same protocol/type, different names."
    elif case_id == "C":
        passed = methods == ["storage_semantics"]
        note = "Flash storage semantics with different IDs/names."
    elif case_id == "D":
        passed = not alignment.matches and "ambiguous" in reasons
        note = "Two equal HTTPS candidates remain unmatched."
    elif case_id in {"E", "F"}:
        passed = not alignment.matches and "missing_in_other_artifact" in reasons
        note = "Entity absent from the other artifact."
    else:
        passed = False
        note = ""
    return SyntheticCaseRow(
        case_id=case_id,
        expected=expected,
        actual_methods=methods,
        unmatched_reasons=reasons,
        passed=passed,
        notes=note,
    )


def _synthetic_models(case_id: str) -> tuple[CanonicalModel, CanonicalModel, str]:
    arch_e = architecture_evidence()
    src_e = source_evidence()
    if case_id == "A":
        return (
            model(
                system_id="arch",
                evidence=[arch_e],
                interfaces=[
                    interface(
                        interface_id="arch_fw",
                        name="HTTPS Firmware Update",
                        protocol="HTTPS",
                        evidence="e_arch",
                        interface_type=InterfaceType.application,
                    )
                ],
            ),
            model(
                system_id="src",
                evidence=[src_e],
                interfaces=[
                    interface(
                        interface_id="src_fw",
                        name="HTTPS firmware update implementation",
                        protocol="HTTPS",
                        evidence="e_src",
                        interface_type=InterfaceType.network,
                    )
                ],
            ),
            "normalized_name",
        )
    if case_id == "B":
        return (
            model(
                system_id="arch",
                evidence=[arch_e],
                interfaces=[interface(interface_id="arch_mqtt", name="Cloud MQTT", protocol="MQTT", evidence="e_arch")],
            ),
            model(
                system_id="src",
                evidence=[src_e],
                interfaces=[interface(interface_id="src_mqtt", name="mqtt_publish", protocol="MQTT", evidence="e_src")],
            ),
            "protocol_type",
        )
    if case_id == "C":
        return (
            model(
                system_id="arch",
                evidence=[arch_e],
                data_stores=[store(store_id="arch_flash", name="Firmware Flash", evidence="e_arch")],
            ),
            model(
                system_id="src",
                evidence=[src_e],
                data_stores=[store(store_id="src_flash", name="nvm0", evidence="e_src")],
            ),
            "storage_semantics",
        )
    if case_id == "D":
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
                    interface(interface_id="src_https_a", name="HTTPS", protocol="HTTPS", evidence="e_src"),
                    interface(interface_id="src_https_b", name="HTTPS", protocol="HTTPS", evidence="e_src"),
                ],
            ),
            "ambiguous",
        )
    if case_id == "E":
        return (
            model(
                system_id="arch",
                evidence=[arch_e],
                interfaces=[
                    interface(
                        interface_id="arch_jtag",
                        name="JTAG",
                        protocol="JTAG",
                        evidence="e_arch",
                        interface_type=InterfaceType.physical,
                    )
                ],
            ),
            model(
                system_id="src",
                evidence=[src_e],
                interfaces=[interface(interface_id="src_mqtt", name="MQTT", protocol="MQTT", evidence="e_src")],
            ),
            "missing_in_other_artifact",
        )
    if case_id == "F":
        intended, observed, _expected = _synthetic_models("E")
        return observed, intended, "missing_in_other_artifact"
    raise KeyError(case_id)


def _known(value: str | None) -> bool:
    if value is None or not str(value).strip():
        return False
    return str(value).strip().lower() != "unknown"


def _rate(matched: int, total: int) -> float | None:
    if total == 0:
        return None
    return matched / total


def _canonical_protocol(value: str | None) -> str | None:
    if not value:
        return None
    text = value.strip().upper()
    return text or None


def _semantic_tokens(entity: Any) -> set[str]:
    name = getattr(entity, "name", "") or ""
    protocol = getattr(entity, "protocol", None) or ""
    raw_type = getattr(entity, "type", "") or ""
    if not isinstance(raw_type, str):
        raw_type = getattr(raw_type, "value", "") or ""
    return {item.upper() for item in _PROTOCOL_RE.findall(f"{name} {protocol} {raw_type}")}


def _stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class _Index:
    def __init__(self, architecture: CanonicalModel, implementation: CanonicalModel, alignment: AlignmentResult) -> None:
        self.architecture = architecture
        self.implementation = implementation
        self.alignment = alignment
        self.warnings = list(alignment.warnings)
        self.matched_tokens: set[str] = set()
        for pair in alignment.matches:
            entity = self.arch_entity(pair) or self.impl_entity(pair)
            if entity is not None:
                self.matched_tokens |= _semantic_tokens(entity)

    def arch_entity(self, pair: AlignmentPair) -> Any:
        return self._lookup(self.architecture, pair.kind, pair.architecture_entity_id)

    def impl_entity(self, pair: AlignmentPair) -> Any:
        return self._lookup(self.implementation, pair.kind, pair.implementation_entity_id)

    def _lookup(self, model: CanonicalModel, kind: AlignmentKind, entity_id: str | None) -> Any:
        if not entity_id:
            return None
        collections = {
            AlignmentKind.component: model.components,
            AlignmentKind.interface: model.interfaces,
            AlignmentKind.datastore: model.data_stores,
        }
        for item in collections[kind]:
            if item.id == entity_id:
                return item
        return None

    def flow_tokens(self, side: str) -> set[str]:
        model = self.architecture if side == "architecture" else self.implementation
        tokens: set[str] = set()
        for flow in model.data_flows:
            tokens |= {item.upper() for item in _PROTOCOL_RE.findall(f"{flow.protocol or ''} {flow.data or ''}")}
        return tokens

    def all_tokens(self, side: str) -> set[str]:
        model = self.architecture if side == "architecture" else self.implementation
        tokens: set[str] = set()
        for item in list(model.components) + list(model.interfaces) + list(model.data_stores):
            tokens |= _semantic_tokens(item)
        tokens |= self.flow_tokens(side)
        return tokens

    def name_in_other(self, name: str, side: str) -> bool:
        model = self.architecture if side == "architecture" else self.implementation
        needle = re.sub(r"[^a-z0-9]+", "", name.lower())
        if not needle:
            return False
        names = [item.name for item in list(model.components) + list(model.interfaces) + list(model.data_stores)]
        return any(re.sub(r"[^a-z0-9]+", "", item.lower()) == needle for item in names)

    def software_granularity_gap(self) -> bool:
        arch = sum(1 for item in self.architecture.components if item.type.value == "software")
        impl = sum(1 for item in self.implementation.components if item.type.value == "software")
        return arch != impl and min(arch, impl) == 1 and max(arch, impl) > 1

    def ambiguous(self, kind: str, entity: Any) -> bool:
        if any("ambiguous" in item for item in self.warnings):
            return True
        protocol = _canonical_protocol(getattr(entity, "protocol", None))
        if kind != "interface" or not protocol or entity is None:
            return False
        itype = _enum_value(getattr(entity, "type", None))
        pool = self.implementation.interfaces
        others = [
            item
            for item in pool
            if _canonical_protocol(item.protocol) == protocol and _enum_value(item.type) == itype
        ]
        return len(others) > 1


def gateway_baseline_ok() -> bool:
    counts = evaluate_project_scenario("connected_sensor_gateway_analysis_only").analysis.actual_counts
    return (
        counts.component_count,
        counts.interface_count,
        counts.data_flow_count,
        counts.attack_surface_count,
        counts.threat_count,
        counts.attack_tree_count,
        counts.security_test_count,
        counts.validation_result_count,
    ) == (6, 4, 8, 15, 58, 58, 117, 117)


def main(argv: list[str] | None = None) -> int:
    del argv
    report = evaluate_source_alignment_gap()
    json_path, md_path = write_artifacts(report)
    print(
        f"schema={report.schema_version} repeatable={report.repeatable} "
        f"arch_rate={report.architecture_coverage.overall_entity_alignment_rate} "
        f"src_rate={report.source_coverage.overall_entity_alignment_rate} "
        f"comparable={report.property_totals.comparable_property_pairs}"
    )
    print(f"wrote {json_path} {md_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

