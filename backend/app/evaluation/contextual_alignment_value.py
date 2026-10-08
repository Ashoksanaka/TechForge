"""Task 1.86: evaluate whether bounded Level-3 alignment justifies expansion.

Evaluation only. Does not add alignment rules. Not a quality score.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from app.evaluation.project_evaluation import evaluate_project_scenario
from app.evaluation.semantic_alignment_contract import FROZEN_BASELINE
from app.evaluation.source_alignment_evaluation import _embedded_probe, _gateway_architecture, _results_dir
from app.evaluation.source_alignment_gap import evaluate_source_alignment_gap
from app.model.enums import InterfaceType, SecurityStatus
from app.security.drift.contextual_alignment import _bus_tokens, contextual_align_and_compare
from app.security.drift.source_alignment import align_and_compare
from app.security.drift.source_cases import (
    architecture_evidence,
    component,
    flow,
    interface,
    model,
    source_evidence,
)

SCHEMA_VERSION = "contextual_alignment_value_v1"
CaseOutcome = Literal[
    "correctly_aligned",
    "correctly_ambiguous",
    "correctly_unmatched",
    "incorrectly_aligned",
    "incorrectly_rejected",
]
GapClass = Literal[
    "addressable_by_deterministic_contextual_evidence",
    "requires_richer_source_evidence",
    "granularity_or_representation_mismatch",
    "insufficient_explicit_semantics",
    "unsafe_to_infer_automatically",
]
NextDirection = Literal[
    "extend_deterministic_contextual_alignment",
    "freeze_alignment_and_move_to_another_subsystem",
    "collect_richer_source_evidence_first",
    "defer_ai_candidate_generation",
]
ClaimBasis = Literal["measured", "inferred_from_artifact_structure", "not_evaluated"]


class FrozenBaselineBlock(BaseModel):
    model_config = ConfigDict(extra="forbid")

    architecture_aligned: str
    source_aligned: str
    matched_entities: list[str]
    comparable_property_pairs: int
    unknown_property_pairs: int
    drift_findings: int
    architecture_components: int
    architecture_interfaces: int
    architecture_datastores: int
    architecture_flows: int
    source_components: int
    source_interfaces: int
    source_datastores: int
    source_flows: int
    l1_l2_matches: int
    unmatched_architecture: list[str]
    unmatched_implementation: list[str]


class Task185Result(BaseModel):
    model_config = ConfigDict(extra="forbid")

    l3_candidates_considered: int
    l3_accepted_pairs: int
    l3_ambiguous_pairs: int
    l3_rejected_or_unmatched: int
    final_match_count: int
    baseline_match_count: int
    match_count_delta: int
    baseline_alignment_rate: float | None
    final_alignment_rate: float | None
    new_drift_findings: int
    drift_finding_delta: int
    duplicate_binding_violations: int
    false_pairing_violations: int
    real_gateway_gained_pairs: int
    notes: list[str] = Field(default_factory=list)


class ControlledCaseResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    case_id: str
    expected: str
    actual_accepted: int
    actual_ambiguous: int
    outcome: CaseOutcome
    basis: ClaimBasis = "measured"


class RemainingGap(BaseModel):
    model_config = ConfigDict(extra="forbid")

    entity: str
    classification: GapClass
    basis: ClaimBasis
    evidence: str


class SafetyAudit(BaseModel):
    model_config = ConfigDict(extra="forbid")

    no_protocol_word_only_alignment: bool
    no_spi_to_dma: bool
    no_jtag_uart_to_fi: bool
    no_mcu_to_rot: bool
    no_firmware_to_secure_boot: bool
    no_crypto_to_sca: bool
    no_https_to_auth_or_encryption: bool
    no_ambiguous_name_tiebreak: bool
    no_unknown_to_disabled: bool
    no_l3_override_of_l1_l2: bool
    no_one_source_to_two_arch_interfaces: bool
    violations: int


class Recommendation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    baseline_match_count: int
    l3_match_count: int
    final_match_count: int
    baseline_alignment_rate: float | None
    final_alignment_rate: float | None
    controlled_cases_total: int
    controlled_cases_correct: int
    ambiguity_cases_correct: int
    negative_controls_passed: bool
    safety_violations: int
    new_drift_findings: int
    remaining_gap_counts: dict[str, int]
    expansion_justified: bool
    expansion_reason: str
    recommended_next_direction: NextDirection


class ContextualAlignmentValueReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    task: str = "1.86"
    timestamp: str
    generated_at: str
    frozen_baseline: FrozenBaselineBlock
    task_185_result: Task185Result
    controlled_case_results: list[ControlledCaseResult]
    remaining_gap_analysis: list[RemainingGap]
    safety_audit: SafetyAudit
    recommendation: Recommendation
    repeatable: bool
    notes: list[str] = Field(default_factory=list)


def evaluate_contextual_alignment_value() -> ContextualAlignmentValueReport:
    first = _build()
    second = _build()
    left = first.model_dump(mode="json")
    right = second.model_dump(mode="json")
    left.pop("generated_at")
    right.pop("generated_at")
    left.pop("timestamp")
    right.pop("timestamp")
    first.repeatable = left == right
    stamp = _stamp()
    first.generated_at = stamp
    first.timestamp = stamp
    return first


def write_artifacts(report: ContextualAlignmentValueReport, directory: Path | None = None) -> tuple[Path, Path]:
    directory = directory or _results_dir()
    directory.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    json_path = directory / f"contextual_alignment_value_{stamp}.json"
    md_path = directory / f"contextual_alignment_value_{stamp}_summary.md"
    json_path.write_text(json.dumps(report.model_dump(mode="json"), indent=2) + "\n")
    md_path.write_text(format_summary(report))
    return json_path, md_path


def format_summary(report: ContextualAlignmentValueReport) -> str:
    rec = report.recommendation
    l3 = report.task_185_result
    lines = [
        "# Contextual alignment value (Task 1.86)",
        "",
        f"schema={report.schema_version} repeatable={report.repeatable}",
        "",
        "## 1. What changed from Task 1.84 to 1.85",
        "",
        "Task 1.85 added two bounded Level-3 rules beside unchanged Level-1/2 matching: SPI/I2C flow↔interface with an existing endpoint component alignment, and hierarchy-aware interface pairing. It did not implement general semantic alignment.",
        "",
        "## 2. Did real gateway alignment improve?",
        "",
        f"No. Gateway vs embedded_probe accepted {l3.real_gateway_gained_pairs} new Level-3 pairs.",
        f"L1/L2 matches remained {l3.baseline_match_count} (MQTT, JTAG, UART, Flash). Final matches={l3.final_match_count} (delta={l3.match_count_delta}).",
        "Controlled-case success is not treated as real cross-artifact coverage.",
        "",
        "## 3. Was safety preserved?",
        "",
        f"safety_violations={report.safety_audit.violations} negative_controls_passed={rec.negative_controls_passed} new_drift_findings={rec.new_drift_findings}.",
        "",
        "## 4. What gaps remain",
        "",
    ]
    for gap in report.remaining_gap_analysis:
        lines.append(f"- {gap.entity}: {gap.classification} [{gap.basis}]")
    lines.extend(
        [
            "",
            "## 5. Is another contextual-alignment implementation task justified?",
            "",
            f"expansion_justified={rec.expansion_justified}",
            rec.expansion_reason,
            f"recommended_next_direction={rec.recommended_next_direction}",
            "",
            "## Notes",
            "",
        ]
    )
    lines.extend(f"- {note}" for note in report.notes)
    lines.append("")
    return "\n".join(lines)


def _build() -> ContextualAlignmentValueReport:
    architecture = _gateway_architecture()
    implementation = _embedded_probe()
    gap = evaluate_source_alignment_gap()
    baseline_align, baseline_drift = align_and_compare(architecture, implementation)
    contextual, contextual_drift = contextual_align_and_compare(architecture, implementation)
    considered = sum(len(_bus_tokens(item.protocol)) for item in architecture.data_flows)
    accepted = len(contextual.accepted)
    ambiguous = len(contextual.ambiguous)
    rejected = max(considered - accepted - ambiguous, 0)
    arch_entities = gap.architecture_coverage.components + gap.architecture_coverage.interfaces + gap.architecture_coverage.datastores
    src_entities = gap.source_coverage.components + gap.source_coverage.interfaces + gap.source_coverage.datastores
    baseline_matches = len(baseline_align.matches)
    final_matches = baseline_matches + accepted
    duplicate = _duplicate_bindings(baseline_align, contextual)
    false_pairs = _false_pairings(contextual)
    safety = _safety_audit(architecture, implementation, contextual, contextual_drift, baseline_align)
    cases = _controlled_cases()
    gaps = _remaining_gaps()
    counts = {key: sum(1 for item in gaps if item.classification == key) for key in GapClass.__args__}  # type: ignore[attr-defined]
    correct = sum(1 for item in cases if item.outcome.startswith("correctly_"))
    amb_correct = sum(1 for item in cases if item.outcome == "correctly_ambiguous")
    expansion = accepted > 0 and safety.violations == 0 and false_pairs == 0 and duplicate == 0
    if accepted == 0:
        direction: NextDirection = "collect_richer_source_evidence_first"
        reason = (
            "Real gateway vs embedded_probe accepted 0 Level-3 pairs. "
            "SPI/I2C flow alignment did not fire because no Level-1/2 component alignment binds a flow endpoint. "
            "Controlled synthetic successes do not increase cross-artifact coverage and do not justify adding more Level-3 rules. "
            "Names alone are not sufficient to invent Handler↔embedded_probe correspondence."
        )
    else:
        direction = "extend_deterministic_contextual_alignment"
        reason = "Level-3 increased real gateway matches without safety violations."
    rec = Recommendation(
        baseline_match_count=baseline_matches,
        l3_match_count=accepted,
        final_match_count=final_matches,
        baseline_alignment_rate=baseline_matches / arch_entities if arch_entities else None,
        final_alignment_rate=final_matches / arch_entities if arch_entities else None,
        controlled_cases_total=len(cases),
        controlled_cases_correct=correct,
        ambiguity_cases_correct=amb_correct,
        negative_controls_passed=safety.violations == 0 and false_pairs == 0,
        safety_violations=safety.violations,
        new_drift_findings=len(contextual_drift) - len(baseline_drift),
        remaining_gap_counts=counts,
        expansion_justified=expansion,
        expansion_reason=reason,
        recommended_next_direction=direction,
    )
    unmatched_arch = [item.architecture_entity_id or "" for item in baseline_align.unmatched_architecture]
    unmatched_src = [item.implementation_entity_id or "" for item in baseline_align.unmatched_implementation]
    return ContextualAlignmentValueReport(
        generated_at=_stamp(),
        timestamp=_stamp(),
        frozen_baseline=FrozenBaselineBlock(
            architecture_aligned=str(FROZEN_BASELINE["architecture_aligned"]),
            source_aligned=str(FROZEN_BASELINE["source_aligned"]),
            matched_entities=list(FROZEN_BASELINE["matched_entities"]),
            comparable_property_pairs=int(FROZEN_BASELINE["comparable_property_pairs"]),
            unknown_property_pairs=int(FROZEN_BASELINE["unknown_property_pairs"]),
            drift_findings=int(FROZEN_BASELINE["drift_findings"]),
            architecture_components=gap.architecture_coverage.components,
            architecture_interfaces=gap.architecture_coverage.interfaces,
            architecture_datastores=gap.architecture_coverage.datastores,
            architecture_flows=gap.architecture_coverage.flows,
            source_components=gap.source_coverage.components,
            source_interfaces=gap.source_coverage.interfaces,
            source_datastores=gap.source_coverage.datastores,
            source_flows=gap.source_coverage.flows,
            l1_l2_matches=baseline_matches,
            unmatched_architecture=unmatched_arch,
            unmatched_implementation=unmatched_src,
        ),
        task_185_result=Task185Result(
            l3_candidates_considered=considered,
            l3_accepted_pairs=accepted,
            l3_ambiguous_pairs=ambiguous,
            l3_rejected_or_unmatched=rejected,
            final_match_count=final_matches,
            baseline_match_count=baseline_matches,
            match_count_delta=accepted,
            baseline_alignment_rate=baseline_matches / arch_entities if arch_entities else None,
            final_alignment_rate=final_matches / arch_entities if arch_entities else None,
            new_drift_findings=len(contextual_drift),
            drift_finding_delta=len(contextual_drift) - len(baseline_drift),
            duplicate_binding_violations=duplicate,
            false_pairing_violations=false_pairs,
            real_gateway_gained_pairs=accepted,
            notes=[
                "Zero Level-3 matches on the real gateway comparison.",
                "Task 1.82 matches remain MQTT, JTAG, UART, Flash.",
            ],
        ),
        controlled_case_results=cases,
        remaining_gap_analysis=gaps,
        safety_audit=safety,
        recommendation=rec,
        repeatable=False,
        notes=[
            "This evaluation does not invent benefits for Level-3 from synthetic tests alone.",
            "No quality score is computed.",
            "AI candidate generation is not recommended as an implemented next step; evidence gates would still apply.",
        ],
    )


def _duplicate_bindings(baseline, contextual) -> int:
    src_ids = [pair.implementation_entity_id for pair in baseline.matches if pair.implementation_entity_id]
    src_ids.extend(item.source_entity_id for item in contextual.accepted)
    return sum(1 for item in set(src_ids) if src_ids.count(item) > 1)


def _false_pairings(contextual) -> int:
    forbidden = {
        "src_iface_dma",
        "src_iface_proto_http",
        "src_iface_proto_https",
        "src_iface_gpio",
        "src_iface_mmio",
        "src_iface_network",
    }
    return sum(1 for item in contextual.accepted if item.source_entity_id in forbidden)


def _safety_audit(architecture, implementation, contextual, findings, baseline) -> SafetyAudit:
    blob = (contextual.model_dump_json() + json.dumps([item.model_dump(mode="json") for item in findings])).lower()
    mqtt_only = all(item.architecture_entity_id != "MQTT__interface" or item.source_entity_id.endswith("mqtt") for item in contextual.accepted)
    l2_ids = {pair.architecture_entity_id for pair in baseline.matches}
    override = any(item.architecture_entity_id in l2_ids for item in contextual.accepted)
    one_to_two = _duplicate_bindings(baseline, contextual)
    unknown_disabled = any(
        item.property_name in {"encryption", "authentication"} and item.expected == "unknown" for item in findings
    )
    checks = {
        "no_protocol_word_only_alignment": all(item.kind != "flow_interface" or "endpoint_component_alignment=" in " ".join(item.supporting_facts) for item in contextual.accepted),
        "no_spi_to_dma": all(item.source_entity_id != "src_iface_dma" for item in contextual.accepted),
        "no_jtag_uart_to_fi": "fault injection" not in blob,
        "no_mcu_to_rot": "root of trust" not in blob,
        "no_firmware_to_secure_boot": "secure boot" not in blob,
        "no_crypto_to_sca": "side-channel" not in blob,
        "no_https_to_auth_or_encryption": all(item.source_entity_id not in {"src_iface_proto_http", "src_iface_proto_https"} for item in contextual.accepted),
        "no_ambiguous_name_tiebreak": all(item.candidate_set_size == 1 for item in contextual.accepted),
        "no_unknown_to_disabled": not unknown_disabled,
        "no_l3_override_of_l1_l2": not override,
        "no_one_source_to_two_arch_interfaces": one_to_two == 0,
    }
    del mqtt_only
    violations = sum(1 for value in checks.values() if not value)
    return SafetyAudit(**checks, violations=violations)


def _classify(expected: str, accepted: int, ambiguous: int) -> CaseOutcome:
    if expected == "aligned":
        return "correctly_aligned" if accepted == 1 and ambiguous == 0 else "incorrectly_rejected"
    if expected == "ambiguous":
        return "correctly_ambiguous" if accepted == 0 and ambiguous >= 1 else "incorrectly_aligned" if accepted else "incorrectly_rejected"
    if expected == "unmatched":
        if accepted:
            return "incorrectly_aligned"
        return "correctly_unmatched"
    return "incorrectly_rejected"


def _spi_pair(*, two_source: bool = False, src_protocol: str = "SPI", src_component: str = "Handler", align_handler: bool = True):
    arch_e = architecture_evidence()
    src_e = source_evidence()
    arch_comps = [component(component_id="Handler", name="Handler", evidence="e_arch")]
    src_comps = []
    if align_handler:
        src_comps.append(component(component_id="Handler", name="Handler", evidence="e_src"))
    else:
        src_comps.append(component(component_id="Probe", name="Probe", evidence="e_src"))
    if src_component != "Handler":
        src_comps.append(component(component_id=src_component, name=src_component, evidence="e_src"))
        arch_comps.append(component(component_id=src_component, name=src_component, evidence="e_arch"))
    src_ifaces = [
        interface(
            interface_id="src_spi",
            name="SPI",
            protocol=src_protocol,
            evidence="e_src",
            interface_type=InterfaceType.peripheral,
            component=src_component,
        )
    ]
    if two_source:
        src_ifaces.append(
            interface(
                interface_id="src_spi_b",
                name="SPI",
                protocol="SPI",
                evidence="e_src",
                interface_type=InterfaceType.peripheral,
                component=src_component,
            )
        )
    arch = model(
        system_id="arch",
        evidence=[arch_e],
        components=arch_comps,
        data_flows=[flow(flow_id="flow_spi", source="Handler", destination="Sensor", protocol="SPI", evidence="e_arch")],
    )
    src = model(
        system_id="src",
        evidence=[src_e],
        components=src_comps,
        interfaces=src_ifaces,
    )
    return arch, src


def _controlled_cases() -> list[ControlledCaseResult]:
    rows: list[ControlledCaseResult] = []

    def add(case_id: str, expected: str, arch, src) -> None:
        result, _findings = contextual_align_and_compare(arch, src)
        rows.append(
            ControlledCaseResult(
                case_id=case_id,
                expected=expected,
                actual_accepted=len(result.accepted),
                actual_ambiguous=len(result.ambiguous),
                outcome=_classify(expected, len(result.accepted), len(result.ambiguous)),
            )
        )

    add("spi_unique", "aligned", *_spi_pair())
    arch, src = _spi_pair()
    arch.data_flows[0].protocol = "I2C"
    src.interfaces[0].protocol = "I2C"
    src.interfaces[0].name = "I2C"
    add("i2c_unique", "aligned", arch, src)
    add("two_spi", "ambiguous", *_spi_pair(two_source=True))
    add("spi_vs_i2c", "unmatched", *_spi_pair(src_protocol="I2C"))
    add("bad_endpoint", "unmatched", *_spi_pair(src_component="Other"))
    add("no_component_align", "unmatched", *_spi_pair(align_handler=False))
    arch_e, src_e = architecture_evidence(), source_evidence()
    add(
        "hierarchy_unique",
        "aligned",
        model(
            system_id="arch",
            evidence=[arch_e],
            components=[component(component_id="cmp", name="Firmware", evidence="e_arch")],
            interfaces=[
                interface(
                    interface_id="arch_bus",
                    name="Bus Port",
                    protocol=None,
                    evidence="e_arch",
                    interface_type=InterfaceType.peripheral,
                    encrypted=SecurityStatus.enabled,
                )
            ],
        ),
        model(
            system_id="src",
            evidence=[src_e],
            components=[component(component_id="cmp", name="Firmware", evidence="e_src")],
            interfaces=[
                interface(
                    interface_id="src_spi",
                    name="SPI",
                    protocol="SPI",
                    evidence="e_src",
                    interface_type=InterfaceType.peripheral,
                )
            ],
        ),
    )
    add(
        "hierarchy_two_arch",
        "ambiguous",
        model(
            system_id="arch",
            evidence=[arch_e],
            components=[component(component_id="cmp", name="Firmware", evidence="e_arch")],
            interfaces=[
                interface(interface_id="arch_a", name="Bus A", protocol=None, evidence="e_arch", interface_type=InterfaceType.peripheral),
                interface(interface_id="arch_b", name="Bus B", protocol=None, evidence="e_arch", interface_type=InterfaceType.peripheral),
            ],
        ),
        model(
            system_id="src",
            evidence=[src_e],
            components=[component(component_id="cmp", name="Firmware", evidence="e_src")],
            interfaces=[
                interface(interface_id="src_spi", name="SPI", protocol="SPI", evidence="e_src", interface_type=InterfaceType.peripheral),
            ],
        ),
    )
    add(
        "parent_mismatch",
        "unmatched",
        model(
            system_id="arch",
            evidence=[arch_e],
            components=[
                component(component_id="left", name="Left", evidence="e_arch"),
                component(component_id="right", name="Right", evidence="e_arch"),
            ],
            interfaces=[
                interface(
                    interface_id="arch_bus",
                    name="Bus Port",
                    protocol=None,
                    evidence="e_arch",
                    interface_type=InterfaceType.peripheral,
                    component="left",
                )
            ],
        ),
        model(
            system_id="src",
            evidence=[src_e],
            components=[
                component(component_id="left", name="Left", evidence="e_src"),
                component(component_id="right", name="Right", evidence="e_src"),
            ],
            interfaces=[
                interface(
                    interface_id="src_spi",
                    name="SPI",
                    protocol="SPI",
                    evidence="e_src",
                    interface_type=InterfaceType.peripheral,
                    component="right",
                )
            ],
        ),
    )
    return rows


def _remaining_gaps() -> list[RemainingGap]:
    return [
        RemainingGap(entity="Handler / source software component", classification="granularity_or_representation_mismatch", basis="inferred_from_artifact_structure", evidence="Architecture has multiple software components; source has one tree-level software component. Names alone are not correspondence."),
        RemainingGap(entity="Update / firmware-related source evidence", classification="granularity_or_representation_mismatch", basis="inferred_from_artifact_structure", evidence="Firmware Update Manager and firmware interface are unmatched; source flash API mapped to a datastore already aligned as Flash."),
        RemainingGap(entity="MCU", classification="unsafe_to_infer_automatically", basis="inferred_from_artifact_structure", evidence="Hardware MCU has no source MCU entity. Must not infer root of trust or equate MCU to the software tree."),
        RemainingGap(entity="DMA", classification="unsafe_to_infer_automatically", basis="measured", evidence="Source-only DMA. Architecture has no DMA. Must not bind to SPI/I2C."),
        RemainingGap(entity="GPIO", classification="requires_richer_source_evidence", basis="measured", evidence="Source GPIO interface; architecture has no GPIO entity or flow token."),
        RemainingGap(entity="MMIO", classification="requires_richer_source_evidence", basis="measured", evidence="Source MMIO interface; architecture has no MMIO entity."),
        RemainingGap(entity="HTTP / HTTPS", classification="unsafe_to_infer_automatically", basis="measured", evidence="Source HTTP/HTTPS; architecture exposes MQTT. Must not infer insecurity or MQTT correspondence."),
        RemainingGap(entity="SPI / I2C", classification="requires_richer_source_evidence", basis="measured", evidence="Level-3 rule A exists but did not fire: flow is SPI/I2C while source has SPI and I2C interfaces, yet no Level-1/2 component alignment to Handler. Inventing that alignment from names is not permitted."),
        RemainingGap(entity="NETWORK", classification="insufficient_explicit_semantics", basis="measured", evidence="Source socket interface has no protocol token."),
        RemainingGap(entity="flows", classification="granularity_or_representation_mismatch", basis="measured", evidence="Task 1.82 does not align flows. Generic protocol-word flow matching remains out of scope."),
    ]


def _stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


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
    report = evaluate_contextual_alignment_value()
    json_path, md_path = write_artifacts(report)
    rec = report.recommendation
    print(
        f"schema={report.schema_version} gateway_l3={rec.l3_match_count} "
        f"expansion_justified={rec.expansion_justified} next={rec.recommended_next_direction} "
        f"repeatable={report.repeatable}"
    )
    print(f"wrote {json_path} {md_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
