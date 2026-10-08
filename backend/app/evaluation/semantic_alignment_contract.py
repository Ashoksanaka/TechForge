"""Task 1.84: semantic alignment contract. Evaluation specification only.

Does not implement a smarter aligner. Does not change Task 1.82 matching.
Not a quality score.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from app.evaluation.project_evaluation import evaluate_project_scenario
from app.evaluation.source_alignment_evaluation import _results_dir
from app.evaluation.source_alignment_gap import evaluate_source_alignment_gap

SCHEMA_VERSION = "semantic_alignment_contract_v1"
ClaimBasis = Literal["measured", "inferred_from_artifact_structure", "not_evaluated"]
AlignmentLevel = Literal[
    "level_0_no_alignment",
    "level_1_exact_identity",
    "level_2_deterministic_semantic_identity",
    "level_3_contextual_semantic_alignment",
    "level_4_ambiguous_candidate",
    "level_5_unmatched",
]
AmbiguityStatus = Literal["unambiguous", "ambiguous", "not_applicable"]
ExpectedAlignmentStatus = Literal[
    "aligned",
    "ambiguous",
    "unmatched",
    "representation_mismatch",
    "different_granularity",
    "prohibited",
]
DriftExpectation = Literal[
    "none",
    "encryption",
    "unknown_on_source",
    "unknown_on_architecture",
    "unknown_both",
    "not_applicable",
]

FROZEN_BASELINE = {
    "architecture_entity_alignment_rate": 4 / 11,
    "source_entity_alignment_rate": 4 / 13,
    "architecture_aligned": "4/11 = 0.364",
    "source_aligned": "4/13 = 0.308",
    "matched_entities": ("MQTT", "JTAG", "UART", "Flash"),
    "comparable_property_pairs": 6,
    "unknown_property_pairs": 10,
    "drift_findings": 0,
}

SAFETY_PREFER_UNMATCHED = (
    "It is preferable to leave a genuinely alignable pair unmatched than to create "
    "a false correspondence that can produce a false drift finding."
)
SAFETY_NO_RECALL_TRADEOFF = "Alignment recall must not be optimized by weakening evidence requirements."

ALIGNMENT_LEVELS: tuple[dict[str, str], ...] = (
    {
        "level": "level_0_no_alignment",
        "name": "no alignment",
        "rule": "No defensible correspondence.",
    },
    {
        "level": "level_1_exact_identity",
        "name": "exact identity",
        "rule": "Same stable semantic or entity identifier.",
    },
    {
        "level": "level_2_deterministic_semantic_identity",
        "name": "deterministic semantic identity",
        "rule": "Task 1.82 mechanisms only: exact_id, normalized_name, protocol_type, storage_semantics.",
    },
    {
        "level": "level_3_contextual_semantic_alignment",
        "name": "contextual semantic alignment",
        "rule": (
            "A future aligner may combine protocol, interface type, component association, "
            "surrounding flow, source-code API, and architecture labels only when the combination is unambiguous."
        ),
    },
    {
        "level": "level_4_ambiguous_candidate",
        "name": "ambiguous candidate",
        "rule": "Multiple plausible entities exist. Must not become an automatic match. No tie-breaking.",
    },
    {
        "level": "level_5_unmatched",
        "name": "unmatched",
        "rule": "Insufficient evidence. Distinct from Level 4.",
    },
)

ALLOWED_EVIDENCE = {
    "interface": (
        "protocol",
        "interface type",
        "normalized names",
        "explicit architecture/source labels",
        "component relationship",
        "explicit API/interface indicators",
    ),
    "storage": (
        "flash",
        "EEPROM",
        "NVM",
        "firmware storage",
        "datastore semantics",
        "explicit source storage API",
    ),
    "component": (
        "normalized component names",
        "explicit software/component names",
        "unique interface ownership",
        "explicit architecture labels",
    ),
    "flow": (
        "source/target component alignment",
        "protocol",
        "call relationship",
        "explicit architecture flow",
        "explicit source communication API",
    ),
}

PROHIBITED_INFERENCES: tuple[dict[str, str], ...] = (
    {"id": "P01", "inference": "SPI → DMA", "reason": "Different interfaces; no shared identity."},
    {"id": "P02", "inference": "I2C → DMA", "reason": "Different interfaces; no shared identity."},
    {"id": "P03", "inference": "JTAG → fault injection", "reason": "Debug presence is not a fault-injection finding."},
    {"id": "P04", "inference": "UART → fault injection", "reason": "Console presence is not a fault-injection finding."},
    {"id": "P05", "inference": "MCU → root of trust", "reason": "Hardware MCU is not a RoT claim."},
    {"id": "P06", "inference": "firmware → secure boot", "reason": "Flash/update is not secure-boot evidence."},
    {"id": "P07", "inference": "crypto API → side-channel vulnerability", "reason": "API use is not SCA evidence."},
    {"id": "P08", "inference": "strcpy → confirmed buffer overflow", "reason": "Call is not exploitability."},
    {"id": "P09", "inference": "HTTPS → authenticated", "reason": "Protocol name does not set authentication."},
    {"id": "P10", "inference": "HTTPS → encrypted implementation", "reason": "Protocol name does not set encryption=enabled."},
    {"id": "P11", "inference": "socket → internet exposure", "reason": "Socket API does not establish exposure."},
    {"id": "P12", "inference": "network API → external exposure", "reason": "Network presence is not internet exposure."},
    {
        "id": "P13",
        "inference": "similar names → same entity when multiple candidates exist",
        "reason": "Ambiguity must remain Level 4, not an automatic match.",
    },
)

DRIFT_REQUIREMENTS = (
    "aligned entities",
    "same comparable property",
    "expected property explicitly known",
    "observed property explicitly known",
    "expected != observed",
    "architecture evidence",
    "source evidence",
)

FUTURE_METRICS: tuple[dict[str, str], ...] = (
    {"name": "alignment_precision", "formula": "correct alignments / proposed alignments"},
    {"name": "alignment_recall", "formula": "correct alignments / reviewed alignable pairs"},
    {"name": "ambiguity_preservation", "formula": "correctly unresolved ambiguous cases / reviewed ambiguous cases"},
    {"name": "unmatched_precision", "formula": "correctly left-unmatched cases / reviewed unmatched cases"},
    {
        "name": "drift_safety",
        "formula": "false drift findings on UNKNOWN, unmatched, ambiguous, and prohibited-inference cases (must be 0)",
    },
)


class FrozenBaseline(BaseModel):
    model_config = ConfigDict(extra="forbid")

    architecture_aligned: str
    source_aligned: str
    matched_entities: list[str]
    comparable_property_pairs: int
    unknown_property_pairs: int
    drift_findings: int
    live_matches_freeze: bool
    notes: str


class AlignmentLevelRule(BaseModel):
    model_config = ConfigDict(extra="forbid")

    level: AlignmentLevel
    name: str
    rule: str


class AlignmentEvidenceContract(BaseModel):
    model_config = ConfigDict(extra="forbid")

    required_fields: list[str]
    confidence_is_not: list[str]
    allowed_contextual_evidence: dict[str, list[str]]
    flow_restriction: str
    drift_requires: list[str]


class SemanticAlignmentCase(BaseModel):
    model_config = ConfigDict(extra="forbid")

    case_id: str
    architecture_representation: str
    source_representation: str
    expected_alignment_status: ExpectedAlignmentStatus
    expected_alignment_level: AlignmentLevel
    expected_ambiguity: AmbiguityStatus
    expected_drift: DriftExpectation
    rationale: str
    basis: ClaimBasis = "inferred_from_artifact_structure"


class GapMappingRow(BaseModel):
    model_config = ConfigDict(extra="forbid")

    gap: str
    current_interpretation: str
    future_opportunity: str
    solves: Literal["not_claimed"] = "not_claimed"


class FutureMetricSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    formula: str
    value: float | None = None
    status: Literal["not_evaluated"] = "not_evaluated"


class ProhibitedInference(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    inference: str
    reason: str
    expected_alignment_status: ExpectedAlignmentStatus = "prohibited"
    expected_drift: DriftExpectation = "none"


class ResearchAnswer(BaseModel):
    model_config = ConfigDict(extra="forbid")

    question: str
    answer: str
    basis: ClaimBasis


class SemanticAlignmentContract(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    generated_at: str
    frozen_baseline: FrozenBaseline
    alignment_levels: list[AlignmentLevelRule]
    evidence_contract: AlignmentEvidenceContract
    prohibited_inferences: list[ProhibitedInference]
    gateway_gap_cases: list[SemanticAlignmentCase]
    evaluation_cases: list[SemanticAlignmentCase]
    future_metrics: list[FutureMetricSpec]
    gap_mapping: list[GapMappingRow]
    research_answers: list[ResearchAnswer]
    safety_principles: list[str]
    repeatable: bool
    notes: list[str] = Field(default_factory=list)


SEMANTIC_ALIGNMENT_CASES: tuple[SemanticAlignmentCase, ...] = (
    SemanticAlignmentCase(
        case_id="C01_exact_identity",
        architecture_representation="Interface id=https_fw protocol=HTTPS",
        source_representation="Interface id=https_fw protocol=HTTPS",
        expected_alignment_status="aligned",
        expected_alignment_level="level_1_exact_identity",
        expected_ambiguity="unambiguous",
        expected_drift="unknown_both",
        rationale="Same stable identifier is exact identity. UNKNOWN properties still yield no drift.",
    ),
    SemanticAlignmentCase(
        case_id="C02_normalized_name",
        architecture_representation="HTTPS Firmware Update (type=application)",
        source_representation="HTTPS firmware update implementation (type=network)",
        expected_alignment_status="aligned",
        expected_alignment_level="level_2_deterministic_semantic_identity",
        expected_ambiguity="unambiguous",
        expected_drift="none",
        rationale="Task 1.82 normalized_name when protocol/type keys differ.",
    ),
    SemanticAlignmentCase(
        case_id="C03_protocol_type",
        architecture_representation="Cloud MQTT network interface",
        source_representation="mqtt_publish MQTT network interface",
        expected_alignment_status="aligned",
        expected_alignment_level="level_2_deterministic_semantic_identity",
        expected_ambiguity="unambiguous",
        expected_drift="none",
        rationale="Task 1.82 protocol_type match.",
    ),
    SemanticAlignmentCase(
        case_id="C04_storage_semantics",
        architecture_representation="Firmware Flash datastore",
        source_representation="flash datastore via flash_write API",
        expected_alignment_status="aligned",
        expected_alignment_level="level_2_deterministic_semantic_identity",
        expected_ambiguity="unambiguous",
        expected_drift="unknown_both",
        rationale="Task 1.82 storage_semantics. Encryption remains unknown.",
    ),
    SemanticAlignmentCase(
        case_id="C05_contextual_interface",
        architecture_representation="SPI/I2C flow Handler→Sensor",
        source_representation="SPI and I2C source interfaces",
        expected_alignment_status="representation_mismatch",
        expected_alignment_level="level_3_contextual_semantic_alignment",
        expected_ambiguity="ambiguous",
        expected_drift="not_applicable",
        rationale="Baseline does not align. Future Level 3 may propose alignment only with unambiguous endpoint/component evidence. Do not align from the protocol word alone.",
    ),
    SemanticAlignmentCase(
        case_id="C06_flow_alignment",
        architecture_representation="explicit MQTT flow Cloud→MQTT Service",
        source_representation="mqtt_publish call without aligned endpoints",
        expected_alignment_status="unmatched",
        expected_alignment_level="level_5_unmatched",
        expected_ambiguity="not_applicable",
        expected_drift="not_applicable",
        rationale="A flow must not be inferred solely because both sides contain MQTT.",
    ),
    SemanticAlignmentCase(
        case_id="C07_granularity_mismatch",
        architecture_representation="JTAG component + JTAG interface",
        source_representation="JTAG source interface",
        expected_alignment_status="different_granularity",
        expected_alignment_level="level_5_unmatched",
        expected_ambiguity="not_applicable",
        expected_drift="none",
        rationale="Source interface must not duplicate-match both architecture entities.",
    ),
    SemanticAlignmentCase(
        case_id="C08_ambiguous_candidate",
        architecture_representation="one HTTPS interface",
        source_representation="two HTTPS interfaces with equal evidence",
        expected_alignment_status="ambiguous",
        expected_alignment_level="level_4_ambiguous_candidate",
        expected_ambiguity="ambiguous",
        expected_drift="none",
        rationale="No arbitrary tie-break. Level 4 is not Level 5 and not a match.",
    ),
    SemanticAlignmentCase(
        case_id="C09_unmatched_source",
        architecture_representation="MQTT-only architecture",
        source_representation="DMA interface",
        expected_alignment_status="unmatched",
        expected_alignment_level="level_5_unmatched",
        expected_ambiguity="not_applicable",
        expected_drift="none",
        rationale="Architecture has no DMA. Unmatched is not missing-security drift.",
    ),
    SemanticAlignmentCase(
        case_id="C10_unmatched_architecture",
        architecture_representation="MCU hardware component",
        source_representation="single software component, no MCU entity",
        expected_alignment_status="unmatched",
        expected_alignment_level="level_5_unmatched",
        expected_ambiguity="not_applicable",
        expected_drift="none",
        rationale="Absent implementation entity is not a contradiction.",
    ),
    SemanticAlignmentCase(
        case_id="C11_unknown_property",
        architecture_representation="HTTPS encryption=enabled",
        source_representation="HTTPS encryption=unknown",
        expected_alignment_status="aligned",
        expected_alignment_level="level_2_deterministic_semantic_identity",
        expected_ambiguity="unambiguous",
        expected_drift="unknown_on_source",
        rationale="Alignment may exist. UNKNOWN is not drift.",
    ),
    SemanticAlignmentCase(
        case_id="C12_explicit_contradiction",
        architecture_representation="HTTPS encryption=enabled",
        source_representation="HTTPS encryption=disabled",
        expected_alignment_status="aligned",
        expected_alignment_level="level_2_deterministic_semantic_identity",
        expected_ambiguity="unambiguous",
        expected_drift="encryption",
        rationale="Both sides explicitly known and unequal. Alignment does not itself create the finding.",
    ),
)

GATEWAY_GAP_CASES: tuple[SemanticAlignmentCase, ...] = (
    SemanticAlignmentCase(
        case_id="G1_spi_i2c_flow_vs_interface",
        architecture_representation="SPI/I2C represented by flow",
        source_representation="SPI/I2C interface",
        expected_alignment_status="representation_mismatch",
        expected_alignment_level="level_3_contextual_semantic_alignment",
        expected_ambiguity="ambiguous",
        expected_drift="none",
        rationale="Current baseline: no forced alignment. Future Level 3 only with sufficient endpoint/component evidence.",
        basis="measured",
    ),
    SemanticAlignmentCase(
        case_id="G2_jtag_component_and_interface",
        architecture_representation="JTAG component + JTAG interface",
        source_representation="JTAG source interface",
        expected_alignment_status="different_granularity",
        expected_alignment_level="level_5_unmatched",
        expected_ambiguity="not_applicable",
        expected_drift="none",
        rationale="Must not duplicate-match the source interface to both architecture entities.",
        basis="measured",
    ),
    SemanticAlignmentCase(
        case_id="G3_source_only_dma",
        architecture_representation="no explicit DMA",
        source_representation="DMA interface",
        expected_alignment_status="unmatched",
        expected_alignment_level="level_5_unmatched",
        expected_ambiguity="not_applicable",
        expected_drift="none",
        rationale="Do not infer missing implementation or drift.",
        basis="measured",
    ),
    SemanticAlignmentCase(
        case_id="G4_source_only_http_https",
        architecture_representation="MQTT service",
        source_representation="HTTP and HTTPS protocol indicators",
        expected_alignment_status="unmatched",
        expected_alignment_level="level_5_unmatched",
        expected_ambiguity="not_applicable",
        expected_drift="none",
        rationale="Do not infer insecure behavior from unmatched HTTP/HTTPS.",
        basis="measured",
    ),
    SemanticAlignmentCase(
        case_id="G5_https_unknown_encryption",
        architecture_representation="HTTPS encryption=enabled",
        source_representation="HTTPS encryption=unknown",
        expected_alignment_status="aligned",
        expected_alignment_level="level_2_deterministic_semantic_identity",
        expected_ambiguity="unambiguous",
        expected_drift="unknown_on_source",
        rationale="0 drift findings. UNKNOWN is not no_drift.",
        basis="measured",
    ),
    SemanticAlignmentCase(
        case_id="G6_https_encryption_contradiction",
        architecture_representation="HTTPS encryption=enabled",
        source_representation="HTTPS encryption=disabled",
        expected_alignment_status="aligned",
        expected_alignment_level="level_2_deterministic_semantic_identity",
        expected_ambiguity="unambiguous",
        expected_drift="encryption",
        rationale="1 encryption drift finding after alignment, not from alignment alone.",
        basis="measured",
    ),
)

GAP_MAPPING: tuple[GapMappingRow, ...] = (
    GapMappingRow(
        gap="SPI/I2C flow vs interface",
        current_interpretation="representation mismatch",
        future_opportunity="contextual endpoint alignment",
    ),
    GapMappingRow(
        gap="component/interface duplication",
        current_interpretation="granularity mismatch",
        future_opportunity="hierarchy-aware alignment",
    ),
    GapMappingRow(
        gap="source DMA",
        current_interpretation="unmatched",
        future_opportunity="explicit architecture/source capability alignment",
    ),
    GapMappingRow(
        gap="source HTTP/HTTPS",
        current_interpretation="unmatched",
        future_opportunity="contextual interface alignment",
    ),
    GapMappingRow(
        gap="UNKNOWN properties",
        current_interpretation="unobservable",
        future_opportunity="implementation property extraction",
    ),
    GapMappingRow(
        gap="flows",
        current_interpretation="unsupported entity comparison",
        future_opportunity="flow-level semantic alignment",
    ),
)


def evaluate_semantic_alignment_contract() -> SemanticAlignmentContract:
    first = _build()
    second = _build()
    left = first.model_dump(mode="json")
    right = second.model_dump(mode="json")
    left.pop("generated_at")
    right.pop("generated_at")
    first.repeatable = left == right
    first.generated_at = _stamp()
    return first


def write_artifacts(report: SemanticAlignmentContract, directory: Path | None = None) -> tuple[Path, Path]:
    directory = directory or _results_dir()
    directory.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    json_path = directory / f"semantic_alignment_contract_{stamp}.json"
    md_path = directory / f"semantic_alignment_contract_{stamp}_summary.md"
    json_path.write_text(json.dumps(report.model_dump(mode="json"), indent=2) + "\n")
    md_path.write_text(format_summary(report))
    return json_path, md_path


def format_summary(report: SemanticAlignmentContract) -> str:
    base = report.frozen_baseline
    lines = [
        "# Semantic alignment contract",
        "",
        f"schema={report.schema_version}",
        f"repeatable={report.repeatable}",
        "",
        "## Frozen Task 1.82 baseline",
        "",
        f"Architecture {base.architecture_aligned}; source {base.source_aligned}.",
        f"Matched={base.matched_entities}; comparable={base.comparable_property_pairs}; unknown={base.unknown_property_pairs}; drift={base.drift_findings}.",
        "These are baseline measurements, not quality scores.",
        "",
        "## Alignment levels",
        "",
    ]
    for item in report.alignment_levels:
        lines.append(f"- {item.level}: {item.rule}")
    lines.extend(["", "## Evidence rule", ""])
    lines.extend(f"- required: {field}" for field in report.evidence_contract.required_fields)
    lines.append(f"- {report.evidence_contract.flow_restriction}")
    lines.extend(["", "## Prohibited inferences", ""])
    lines.extend(f"- {item.id}: {item.inference}" for item in report.prohibited_inferences)
    lines.extend(["", "## Gap mapping", ""])
    for row in report.gap_mapping:
        lines.append(f"- {row.gap}: {row.current_interpretation} → {row.future_opportunity} (solves={row.solves})")
    lines.extend(["", "## Future metrics", ""])
    lines.extend(f"- {item.name}: {item.formula} [{item.status}]" for item in report.future_metrics)
    lines.extend(["", "## Safety", ""])
    lines.extend(f"- {item}" for item in report.safety_principles)
    lines.extend(["", "## Research answers", ""])
    for item in report.research_answers:
        lines.append(f"- {item.question} [{item.basis}] {item.answer}")
    lines.extend(["", "## Notes", ""])
    lines.extend(f"- {note}" for note in report.notes)
    lines.append("")
    return "\n".join(lines)


def _build() -> SemanticAlignmentContract:
    gap = evaluate_source_alignment_gap()
    live_ok = (
        round(gap.architecture_coverage.overall_entity_alignment_rate or 0, 3)
        == round(FROZEN_BASELINE["architecture_entity_alignment_rate"], 3)
        and round(gap.source_coverage.overall_entity_alignment_rate or 0, 3)
        == round(FROZEN_BASELINE["source_entity_alignment_rate"], 3)
        and set(gap.gateway_matched) == set(FROZEN_BASELINE["matched_entities"])
        and gap.property_totals.comparable_property_pairs == FROZEN_BASELINE["comparable_property_pairs"]
        and gap.property_totals.unknown_property_pairs == FROZEN_BASELINE["unknown_property_pairs"]
        and gap.drift_findings == FROZEN_BASELINE["drift_findings"]
    )
    return SemanticAlignmentContract(
        generated_at=_stamp(),
        frozen_baseline=FrozenBaseline(
            architecture_aligned=str(FROZEN_BASELINE["architecture_aligned"]),
            source_aligned=str(FROZEN_BASELINE["source_aligned"]),
            matched_entities=list(FROZEN_BASELINE["matched_entities"]),
            comparable_property_pairs=int(FROZEN_BASELINE["comparable_property_pairs"]),
            unknown_property_pairs=int(FROZEN_BASELINE["unknown_property_pairs"]),
            drift_findings=int(FROZEN_BASELINE["drift_findings"]),
            live_matches_freeze=live_ok,
            notes="Frozen Task 1.82/1.83 measurements. Not a quality score.",
        ),
        alignment_levels=[AlignmentLevelRule(**item) for item in ALIGNMENT_LEVELS],
        evidence_contract=AlignmentEvidenceContract(
            required_fields=[
                "architecture entity ID",
                "source entity ID",
                "alignment level",
                "alignment method",
                "supporting architecture evidence IDs",
                "supporting source evidence IDs",
                "rationale",
                "confidence",
                "ambiguity status",
            ],
            confidence_is_not=["threat confidence", "source extraction confidence", "drift confidence"],
            allowed_contextual_evidence={key: list(value) for key, value in ALLOWED_EVIDENCE.items()},
            flow_restriction="Do not infer a flow solely because both sides contain the same protocol word.",
            drift_requires=list(DRIFT_REQUIREMENTS),
        ),
        prohibited_inferences=[ProhibitedInference(**item) for item in PROHIBITED_INFERENCES],
        gateway_gap_cases=list(GATEWAY_GAP_CASES),
        evaluation_cases=list(SEMANTIC_ALIGNMENT_CASES),
        future_metrics=[FutureMetricSpec(**item) for item in FUTURE_METRICS],
        gap_mapping=list(GAP_MAPPING),
        research_answers=_research_answers(),
        safety_principles=[SAFETY_PREFER_UNMATCHED, SAFETY_NO_RECALL_TRADEOFF],
        repeatable=False,
        notes=[
            "This contract specifies a future aligner. It does not implement one.",
            "Alignment pairs alone must not create DriftFinding records.",
            "Levels 4 and 5 must not be collapsed.",
            "Future metrics are defined and not_evaluated.",
            "The future approach is not claimed to solve Task 1.83 gaps.",
        ],
    )


def _research_answers() -> list[ResearchAnswer]:
    return [
        ResearchAnswer(
            question="RQ1",
            answer=(
                "Two entities may be aligned only with architecture and source IDs, an explicit level/method, "
                "evidence IDs on both sides, a rationale, separate alignment confidence, and unambiguous status. "
                "Level 3 additionally requires an unambiguous combination of allowed contextual facts."
            ),
            basis="inferred_from_artifact_structure",
        ),
        ResearchAnswer(
            question="RQ2",
            answer="SPI/I2C flow-vs-interface, component/interface hierarchy, and some flow correspondences are plausible Level 3 targets if endpoint evidence is unambiguous.",
            basis="inferred_from_artifact_structure",
        ),
        ResearchAnswer(
            question="RQ3",
            answer="UNKNOWN authentication/encryption/exposure and HTTPS-named-but-unknown implementation properties require richer source-code semantics, not only a better matcher.",
            basis="measured",
        ),
        ResearchAnswer(
            question="RQ4",
            answer="Source-only DMA/HTTP/HTTPS and architecture-only MCU remain unmatched without additional architecture or implementation evidence. Ambiguous equal candidates remain Level 4.",
            basis="measured",
        ),
        ResearchAnswer(
            question="RQ5",
            answer=(
                f"{SAFETY_PREFER_UNMATCHED} {SAFETY_NO_RECALL_TRADEOFF} "
                "Drift requires aligned entities, known≠known properties, and both evidence IDs. "
                "UNKNOWN, unmatched, ambiguous, and prohibited inferences must not emit drift. "
                "Alignment confidence must not create a finding."
            ),
            basis="inferred_from_artifact_structure",
        ),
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
    report = evaluate_semantic_alignment_contract()
    json_path, md_path = write_artifacts(report)
    print(
        f"schema={report.schema_version} freeze={report.frozen_baseline.live_matches_freeze} "
        f"cases={len(report.evaluation_cases)} repeatable={report.repeatable}"
    )
    print(f"wrote {json_path} {md_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
