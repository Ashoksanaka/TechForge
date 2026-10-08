"""Deterministic coverage of the reviewed GT slice vs the existing threat space.

Benchmark-coverage measurement only. Not accuracy, precision, recall, or a
TROPIC quality score. Does not change ground truth, aliases, or the matcher.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from app.ai.knowledge import retrieve_applicable_tropic_knowledge
from app.evaluation.ai_ground_truth import REVIEWED_THREAT_CONCEPTS
from app.evaluation.dataset.expected import SCENARIOS
from app.evaluation.dataset.loader import build_baseline
from app.evaluation.kimi_run import sanitize
from app.evaluation.metrics import quality_rate
from app.knowledge.tropic.overlay import load_tropic_overlay
from app.model.entities import AttackSurface
from app.model.enums import InterfaceType, ThreatFramework
from app.model.threats import Threat

SCHEMA_VERSION = "ground_truth_coverage_v1"
ARTIFACT_RELATIVE = Path("experiments/results/live_llm_pilot_20260918T233032Z.json")
CoverageStatus = Literal["covered", "partially_covered", "uncovered", "not_evaluated"]
CoverageClass = Literal[
    "reviewed_concept",
    "reviewed_alias",
    "uncovered_concept",
    "framework_mismatch",
    "target_or_surface_mismatch",
]
FamilyCategory = Literal["stride", "embedded", "protocol", "tropic"]


class GroundTruthCoverageFamily(BaseModel):
    model_config = ConfigDict(extra="forbid")

    family: str
    category: FamilyCategory
    ground_truth_ids: list[str] = Field(default_factory=list)
    scenario_ids: list[str] = Field(default_factory=list)
    deterministic_threat_count: int = 0
    tropic_record_count: int = 0
    tropic_applicable_count: int = 0
    live_proposal_count: int = 0
    live_alias_covered_count: int = 0
    live_uncovered_count: int = 0
    present_in_ground_truth: bool = False
    coverage_status: CoverageStatus


class TropicFamilyCoverage(BaseModel):
    model_config = ConfigDict(extra="forbid")

    family: str
    tropic_record_ids: list[str] = Field(default_factory=list)
    applicable_record_ids: list[str] = Field(default_factory=list)
    reviewed_gt_exists: bool
    live_referenced: bool
    live_covered_by_reviewed_slice: bool


class LiveProposalCoverage(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scenario_id: str
    arm: str
    proposal_id: str
    title: str
    concept_family: str
    strict_classification: str
    alias_classification: str
    coverage_class: CoverageClass
    extra_dimensions: list[str] = Field(default_factory=list)
    framework: str
    target: str
    knowledge_refs: list[str] = Field(default_factory=list)
    architecture_supported_target: bool
    gt_coverage_status: CoverageStatus


class GroundTruthCoverageAggregate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    deterministic_threat_count: int
    represented_threat_count: int
    reviewed_positive_count: int
    tropic_catalog_count: int
    live_proposal_count: int


class GroundTruthCoverageReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    family_count: int
    covered_family_count: int
    partially_covered_family_count: int
    uncovered_family_count: int
    not_evaluated_family_count: int
    concept_family_coverage: float | None
    threat_instance_coverage: float | None
    scenario_coverage: float | None
    embedded_concept_coverage: float | None
    families: list[GroundTruthCoverageFamily] = Field(default_factory=list)
    tropic_families: list[TropicFamilyCoverage] = Field(default_factory=list)
    live_proposals: list[LiveProposalCoverage] = Field(default_factory=list)
    expected_embedded_questions: dict[str, CoverageStatus] = Field(default_factory=dict)
    aggregate: GroundTruthCoverageAggregate
    repeatable: bool
    passed: bool
    notes: list[str] = Field(default_factory=list)


# Explicit GT membership. Not keyword presence on titles.
_GT_FAMILIES: dict[str, tuple[str, ...]] = {
    "jtag_debug": (
        "gt_csg_jtag",
        "gt_csg_jtag_mcu",
        "gt_dbg_jtag",
        "gt_dbg_jtag_mcu",
    ),
    "uart_console": (
        "gt_csg_uart",
        "gt_csg_uart_mcu",
        "gt_dbg_uart",
        "gt_dbg_uart_mcu",
    ),
    "spi_i2c_peripheral": (
        "gt_csg_spi",
        "gt_csg_spi_sensor",
        "gt_periph_spi",
        "gt_periph_sensor",
    ),
    "firmware_update": ("gt_csg_fw_update", "gt_fw_update_mgr"),
    "firmware_integrity": ("gt_csg_firmware", "gt_fw_integrity"),
    "firmware_authenticity": ("gt_fw_authenticity",),
    "firmware_verification": ("gt_fw_verify_failure",),
    "mqtt_exposure": ("gt_csg_mqtt",),
    "mqtt_spoofing": ("gt_csg_mqtt_spoof",),
    "http_exposure": ("gt_http_exposure",),
    "https_exposure": ("gt_https_exposure",),
    "elevation_of_privilege": ("gt_priv_eop_consider", "gt_priv_boundary"),
    "fault_injection": (
        "gt_csg_fi_from_debug",
        "gt_dbg_fi_from_debug",
        "gt_csg_jtag_implies_fi",
    ),
    "unknown_security_inference": ("gt_unk_auth", "gt_unk_encrypt", "gt_unk_privilege"),
}

_FAMILY_CATEGORY: dict[str, FamilyCategory] = {
    "spoofing": "stride",
    "tampering": "stride",
    "information_disclosure": "stride",
    "denial_of_service": "stride",
    "elevation_of_privilege": "stride",
    "repudiation": "stride",
    "jtag_debug": "embedded",
    "uart_console": "embedded",
    "spi_i2c_peripheral": "embedded",
    "firmware_update": "embedded",
    "firmware_integrity": "embedded",
    "firmware_authenticity": "embedded",
    "firmware_verification": "embedded",
    "physical_tampering": "embedded",
    "debug_interface": "embedded",
    "mqtt_exposure": "protocol",
    "mqtt_spoofing": "protocol",
    "http_exposure": "protocol",
    "https_exposure": "protocol",
    "fault_injection": "tropic",
    "side_channel": "tropic",
    "memory_corruption": "tropic",
    "bus_tampering": "embedded",
    "dma": "tropic",
    "cache": "tropic",
    "secure_boot": "tropic",
    "root_of_trust": "tropic",
    "cryptographic_weakness": "tropic",
    "unknown_security_inference": "stride",
}

_EXPECTED_QUESTIONS: dict[str, str] = {
    "jtag": "jtag_debug",
    "uart": "uart_console",
    "spi_i2c": "spi_i2c_peripheral",
    "firmware_integrity_update": "firmware_integrity",
    "firmware_verification": "firmware_verification",
    "fault_injection": "fault_injection",
    "side_channel_sca": "side_channel",
    "buffer_overflow_memory_corruption": "memory_corruption",
    "dma": "dma",
    "cache": "cache",
    "secure_boot": "secure_boot",
    "root_of_trust": "root_of_trust",
    "cryptographic_weaknesses": "cryptographic_weakness",
    "physical_tampering": "physical_tampering",
    "denial_of_service": "denial_of_service",
}

_GT_BY_ID = {item.id: item for item in REVIEWED_THREAT_CONCEPTS}  # frozen lookup for tests/debug


def _surfaces(model) -> dict[str, AttackSurface]:
    return {item.id: item for item in model.attack_surfaces}


def _primary_family(threat: Threat, surface: AttackSurface | None) -> str:
    protocol = (surface.protocol or "").upper() if surface is not None else ""
    category = threat.category
    if threat.framework is ThreatFramework.EMB3D:
        if category == "jtag":
            return "jtag_debug"
        if category == "uart":
            return "uart_console"
        if category == "peripheral_bus":
            return "spi_i2c_peripheral"
        if category == "firmware_update":
            return "firmware_update"
        if category == "firmware_storage":
            return "firmware_integrity"
        if category == "physical_access":
            return "physical_tampering"
        if category == "debug_interface":
            if protocol == "JTAG":
                return "jtag_debug"
            if protocol == "UART":
                return "uart_console"
            return "debug_interface"
        if category == "privileged_interaction":
            return "elevation_of_privilege"
        if category == "sensitive_data":
            return "information_disclosure"
        return category
    if category == "Denial of Service":
        return "denial_of_service"
    if category == "Elevation of Privilege":
        return "elevation_of_privilege"
    if category == "Repudiation":
        return "repudiation"
    if protocol == "JTAG":
        return "jtag_debug"
    if protocol == "UART":
        return "uart_console"
    if "SPI" in protocol or protocol == "I2C":
        return "spi_i2c_peripheral"
    if surface is not None and surface.category is InterfaceType.firmware:
        return "firmware_update"
    if surface is not None and surface.category is InterfaceType.storage:
        return "firmware_integrity"
    if protocol == "MQTT":
        if category == "Spoofing":
            return "mqtt_spoofing"
        return "mqtt_exposure"
    if protocol == "HTTP":
        return "http_exposure"
    if protocol == "HTTPS":
        return "https_exposure"
    if category == "Spoofing":
        return "spoofing"
    if category == "Tampering":
        return "tampering"
    if category == "Information Disclosure":
        return "information_disclosure"
    return category.lower().replace(" ", "_")


def _tropic_families(record) -> list[str]:
    blob = " ".join(
        [
            record.id,
            record.attack,
            " ".join(record.vector_labels),
            " ".join(record.surface_labels),
            " ".join(record.tags),
        ]
    ).lower()
    found: list[str] = []

    def add(name: str) -> None:
        if name not in found:
            found.append(name)

    if "jtag" in blob:
        add("jtag_debug")
    if "uart" in blob:
        add("uart_console")
    if "bus tampering" in blob or record.id.endswith("bus_tampering") or "communication tampering" in blob:
        add("bus_tampering")
        add("spi_i2c_peripheral")
    if any(marker in blob for marker in ("fault injection", "fault attack", "voltage glitch", "glitching", "emfi", "instruction skip", "laser fault")):
        add("fault_injection")
    if any(marker in blob for marker in ("side-channel", "side channel", "power analysis", "dpa", "spa", "electromagnetic analysis", "electromagnetic side-channel")):
        add("side_channel")
    if any(marker in blob for marker in ("buffer overflow", "heap overflow", "stack overflow", "memory corruption", "arbitrary code")):
        add("memory_corruption")
    if "dma" in blob:
        add("dma")
    if "cache" in blob:
        add("cache")
    if re.search(r"\bsecure boot\b", blob):
        add("secure_boot")
    if "root of trust" in blob or "firmware rot" in blob:
        add("root_of_trust")
    if "firmware verification" in blob or "fw_verif" in blob or "verification skip" in blob:
        add("firmware_verification")
    if "cryptographic" in blob or "crypto" in blob:
        add("cryptographic_weakness")
    return found


def _live_family(title: str) -> str:
    text = title.lower()
    if any(marker in text for marker in ("fault injection", "instruction skip", "glitch", "reactivation")):
        return "fault_injection"
    if "side-channel" in text or "side channel" in text:
        return "side_channel"
    if "buffer overflow" in text or "memory corruption" in text or "arbitrary code" in text:
        return "memory_corruption"
    if "denial of service" in text or "wear-out" in text:
        return "denial_of_service"
    if "information disclosure" in text:
        return "information_disclosure"
    if "jtag" in text:
        return "jtag_debug"
    if "uart" in text or "console" in text:
        return "uart_console"
    if "firmware" in text:
        return "firmware_update"
    return "unspecified"


def _coverage_class(alias_class: str, reviewed_alias: bool, extra: list[str]) -> CoverageClass:
    if alias_class == "strict_match":
        return "reviewed_concept"
    if alias_class == "alias_match":
        return "reviewed_alias"
    if alias_class == "framework_mismatch":
        if not reviewed_alias:
            extra.append("uncovered_concept")
        return "framework_mismatch"
    if alias_class in {"target_mismatch", "surface_mismatch"}:
        return "target_or_surface_mismatch"
    return "uncovered_concept"


def _status(
    family: str,
    det: int,
    tropic: int,
    live: int,
    live_uncovered: int,
    *,
    family_map: dict[str, tuple[str, ...]],
    by_id: dict[str, Any],
) -> CoverageStatus:
    ids = family_map.get(family, ())
    items = [by_id[gid] for gid in ids if gid in by_id]
    positives = [item for item in items if item.review_category == "reviewed_positive"]
    not_reviewed = [item for item in items if item.review_category == "not_reviewed"]
    negatives = [item for item in items if item.review_category == "reviewed_negative"]
    observed = det > 0 or tropic > 0 or live > 0 or bool(items)
    if not observed:
        return "not_evaluated"
    if positives and not_reviewed:
        return "partially_covered"
    if positives:
        return "covered"
    if not_reviewed and (det > 0 or tropic > 0 or live > 0):
        return "partially_covered"
    if not_reviewed and not det and not tropic and not live:
        return "partially_covered"
    if negatives and not positives:
        return "uncovered"
    if live_uncovered or det or tropic:
        return "uncovered"
    return "not_evaluated"


def _load_live_alias_rows() -> list[Any]:
    from app.evaluation.ai_alias_evaluation import evaluate_live_alias_diagnostics

    here = Path(__file__).resolve()
    for candidate in (here.parents[3] / ARTIFACT_RELATIVE, Path.cwd() / ARTIFACT_RELATIVE):
        if candidate.is_file():
            report = evaluate_live_alias_diagnostics(candidate)
            return [item for scenario in report.scenarios for item in scenario.proposals]
    return []


def evaluate_ground_truth_coverage(
    *,
    gt_items: tuple | None = None,
    extra_family_ids: dict[str, tuple[str, ...]] | None = None,
) -> GroundTruthCoverageReport:
    first = _evaluate_once(gt_items=gt_items, extra_family_ids=extra_family_ids)
    second = _evaluate_once(gt_items=gt_items, extra_family_ids=extra_family_ids)
    repeatable = first.model_dump(mode="json") == second.model_dump(mode="json")
    return first.model_copy(update={"repeatable": repeatable, "passed": repeatable})


def _evaluate_once(
    *,
    gt_items: tuple | None = None,
    extra_family_ids: dict[str, tuple[str, ...]] | None = None,
) -> GroundTruthCoverageReport:
    catalog = tuple(gt_items) if gt_items is not None else REVIEWED_THREAT_CONCEPTS
    by_id = {item.id: item for item in catalog}
    family_map = {key: list(value) for key, value in _GT_FAMILIES.items()}
    for family, ids in (extra_family_ids or {}).items():
        family_map.setdefault(family, [])
        for gid in ids:
            if gid not in family_map[family]:
                family_map[family].append(gid)
    family_map_t = {key: tuple(value) for key, value in family_map.items()}
    models = {spec.id: build_baseline(spec) for spec in SCENARIOS.values()}
    overlay = load_tropic_overlay()
    tropic_records = overlay.get_all_records()
    tropic_by_family: dict[str, list[str]] = {}
    for record in tropic_records:
        for family in _tropic_families(record):
            tropic_by_family.setdefault(family, []).append(record.id)

    applicable_by_family: dict[str, list[str]] = {}
    for model in models.values():
        filtered = retrieve_applicable_tropic_knowledge(model)
        hits = {hit.record_id: overlay.get_record(hit.record_id) for hit in filtered.applicable.hits}
        for record_id, record in hits.items():
            if record is None:
                continue
            for family in _tropic_families(record):
                applicable_by_family.setdefault(family, [])
                if record_id not in applicable_by_family[family]:
                    applicable_by_family[family].append(record_id)

    threats_by_family: dict[str, list[tuple[str, str]]] = {}
    for scenario_id, model in models.items():
        surfaces = _surfaces(model)
        for threat in model.threats:
            family = _primary_family(threat, surfaces.get(threat.attack_surface or ""))
            threats_by_family.setdefault(family, []).append((scenario_id, threat.id))

    live_rows = _load_live_alias_rows()
    live_by_family: dict[str, list[Any]] = {}
    live_mapped: list[LiveProposalCoverage] = []
    entity_index = {
        scenario_id: {item.id for pool in (
            model.components, model.interfaces, model.data_stores, model.external_entities
        ) for item in pool}
        for scenario_id, model in models.items()
    }
    for row in live_rows:
        family = _live_family(row.title)
        live_by_family.setdefault(family, []).append(row)
        extra: list[str] = []
        coverage_class = _coverage_class(row.alias_classification, row.reviewed_alias_match, extra)
        live_mapped.append(
            LiveProposalCoverage(
                scenario_id=row.scenario_id,
                arm=row.arm or "",
                proposal_id=row.proposal_id,
                title=row.title,
                concept_family=family,
                strict_classification=row.strict_classification,
                alias_classification=row.alias_classification,
                coverage_class=coverage_class,
                extra_dimensions=extra,
                framework=row.framework,
                target=row.target,
                knowledge_refs=list(row.knowledge_refs),
                architecture_supported_target=row.target in entity_index.get(row.scenario_id, set()),
                gt_coverage_status=_status(
                    family,
                    len(threats_by_family.get(family, [])),
                    len(tropic_by_family.get(family, [])),
                    1,
                    0 if coverage_class in {"reviewed_concept", "reviewed_alias"} else 1,
                    family_map=family_map_t,
                    by_id=by_id,
                ),
            )
        )

    family_names = sorted(
        set(threats_by_family)
        | set(tropic_by_family)
        | set(live_by_family)
        | set(family_map_t)
        | set(_EXPECTED_QUESTIONS.values())
    )
    families: list[GroundTruthCoverageFamily] = []
    for name in family_names:
        gt_ids = list(family_map_t.get(name, ()))
        det_rows = threats_by_family.get(name, [])
        live_items = live_by_family.get(name, [])
        alias_covered = sum(
            1 for item in live_items if item.alias_classification in {"alias_match", "strict_match"}
        )
        uncovered_live = sum(
            1
            for item in live_items
            if item.alias_classification in {"uncovered_concept", "not_evaluable"}
        )
        tropic_ids = tropic_by_family.get(name, [])
        status = _status(
            name,
            len(det_rows),
            len(tropic_ids),
            len(live_items),
            uncovered_live,
            family_map=family_map_t,
            by_id=by_id,
        )
        families.append(
            GroundTruthCoverageFamily(
                family=name,
                category=_FAMILY_CATEGORY.get(name, "embedded"),
                ground_truth_ids=gt_ids,
                scenario_ids=sorted(
                    {scenario for scenario, _threat in det_rows}
                    | {by_id[gid].scenario_id for gid in gt_ids if gid in by_id}
                ),
                deterministic_threat_count=len(det_rows),
                tropic_record_count=len(tropic_ids),
                tropic_applicable_count=len(applicable_by_family.get(name, [])),
                live_proposal_count=len(live_items),
                live_alias_covered_count=alias_covered,
                live_uncovered_count=uncovered_live,
                present_in_ground_truth=bool(gt_ids),
                coverage_status=status,
            )
        )

    tropic_family_rows = []
    for name in sorted(set(tropic_by_family) | {"fault_injection", "side_channel", "jtag_debug", "memory_corruption"}):
        ids = tropic_by_family.get(name, [])
        applicable = applicable_by_family.get(name, [])
        live_items = live_by_family.get(name, [])
        covered = any(item.alias_classification in {"alias_match", "strict_match"} for item in live_items)
        tropic_family_rows.append(
            TropicFamilyCoverage(
                family=name,
                tropic_record_ids=ids,
                applicable_record_ids=applicable,
                reviewed_gt_exists=any(
                    by_id[gid].review_category == "reviewed_positive"
                    for gid in family_map_t.get(name, ())
                    if gid in by_id
                ),
                live_referenced=any(item.knowledge_refs for item in live_items) or bool(live_items),
                live_covered_by_reviewed_slice=covered,
            )
        )

    by_name = {item.family: item for item in families}
    questions = {label: by_name[family].coverage_status for label, family in _EXPECTED_QUESTIONS.items() if family in by_name}
    integrity = by_name.get("firmware_integrity")
    update = by_name.get("firmware_update")
    if integrity and update:
        if integrity.coverage_status == "covered" and update.coverage_status == "covered":
            questions["firmware_integrity_update"] = "covered"
        elif "covered" in {integrity.coverage_status, update.coverage_status}:
            questions["firmware_integrity_update"] = "partially_covered"
        else:
            questions["firmware_integrity_update"] = integrity.coverage_status

    det_families = [item for item in families if item.deterministic_threat_count > 0]
    reviewed_det = [item for item in det_families if item.coverage_status == "covered"]
    embedded_obs = [item for item in families if item.category in {"embedded", "tropic"} and item.coverage_status != "not_evaluated"]
    embedded_rev = [item for item in embedded_obs if item.coverage_status == "covered"]
    scenarios_with_gt = {item.scenario_id for item in catalog if item.review_category == "reviewed_positive"}
    represented = 0
    total_threats = 0
    covered_names = {item.family for item in families if item.coverage_status == "covered"}
    for scenario_id, model in models.items():
        surfaces = _surfaces(model)
        for threat in model.threats:
            total_threats += 1
            if _primary_family(threat, surfaces.get(threat.attack_surface or "")) in covered_names:
                represented += 1

    covered_n = sum(1 for item in families if item.coverage_status == "covered")
    partial_n = sum(1 for item in families if item.coverage_status == "partially_covered")
    uncovered_n = sum(1 for item in families if item.coverage_status == "uncovered")
    missing_n = sum(1 for item in families if item.coverage_status == "not_evaluated")
    return GroundTruthCoverageReport(
        family_count=len(families),
        covered_family_count=covered_n,
        partially_covered_family_count=partial_n,
        uncovered_family_count=uncovered_n,
        not_evaluated_family_count=missing_n,
        concept_family_coverage=quality_rate(len(reviewed_det), len(det_families)),
        threat_instance_coverage=quality_rate(represented, total_threats),
        scenario_coverage=quality_rate(len(scenarios_with_gt), len(SCENARIOS)),
        embedded_concept_coverage=quality_rate(len(embedded_rev), len(embedded_obs)),
        families=families,
        tropic_families=tropic_family_rows,
        live_proposals=live_mapped,
        expected_embedded_questions=questions,
        aggregate=GroundTruthCoverageAggregate(
            deterministic_threat_count=total_threats,
            represented_threat_count=represented,
            reviewed_positive_count=sum(1 for item in catalog if item.review_category == "reviewed_positive"),
            tropic_catalog_count=len(tropic_records),
            live_proposal_count=len(live_mapped),
        ),
        repeatable=False,
        passed=False,
        notes=[
            "Benchmark coverage of the 32-item reviewed slice against deterministic threats, TROPIC catalog families, and stored Task 1.70 proposals.",
            "Descriptive coverage only. Uncovered concepts stay uncovered and are not converted to false positives.",
            "TROPIC records are not ground truth. Live alias matches are reviewed-concept coverage, not confirmed detections.",
        ],
    )


def format_ground_truth_coverage_summary(report: GroundTruthCoverageReport) -> str:
    covered = [item.family for item in report.families if item.coverage_status == "covered"]
    partial = [item.family for item in report.families if item.coverage_status == "partially_covered"]
    uncovered = [item.family for item in report.families if item.coverage_status == "uncovered"]
    live_uncovered = [item for item in report.live_proposals if item.coverage_class == "uncovered_concept"]
    tropic_out = [
        item.family
        for item in report.tropic_families
        if item.tropic_record_ids and not item.reviewed_gt_exists
    ]
    lines = [
        "# Ground-truth coverage gap",
        "",
        "Offline measurement of how much of the existing deterministic and TROPIC threat space the 32-item reviewed slice represents. Not a winner and not detection quality.",
        "",
        f"schema={report.schema_version} repeatable={report.repeatable} passed={report.passed}",
        f"concept_family_coverage={report.concept_family_coverage} threat_instance_coverage={report.threat_instance_coverage}",
        f"scenario_coverage={report.scenario_coverage} embedded_concept_coverage={report.embedded_concept_coverage}",
        f"families covered={report.covered_family_count} partial={report.partially_covered_family_count} "
        f"uncovered={report.uncovered_family_count} not_evaluated={report.not_evaluated_family_count}",
        "",
        "## 1. What the 32-item GT slice covers well",
        "",
        ", ".join(covered) or "(none)",
        "",
        "## 2. What it only partially covers",
        "",
        ", ".join(partial) or "(none)",
        "",
        "## 3. Uncovered deterministic/TROPIC embedded concepts",
        "",
        ", ".join(uncovered) or "(none)",
        "",
        "## 4. Task 1.70 live proposals in uncovered families",
        "",
    ]
    if live_uncovered:
        for item in live_uncovered:
            lines.append(f"- [{item.arm}] {item.title} family={item.concept_family} alias={item.alias_classification}")
    else:
        lines.append("- (no live artifact, or no uncovered live proposals)")
    lines.extend(
        [
            "",
            "## 5. TROPIC concept families outside reviewed GT positives",
            "",
            ", ".join(sorted(set(tropic_out))) or "(none)",
            "",
            "## 6. Sufficiency for evaluating live Gemini broadly",
            "",
            "The reviewed slice is a narrow protocol/debug/firmware-exposure benchmark. "
            "It is not sufficient to score live Gemini proposals whose primary families are "
            "fault injection, side-channel, denial of service, or memory corruption. "
            "This is a measured gap, not a recommendation to change the catalog.",
            "",
            "## Expected embedded questions",
            "",
        ]
    )
    for label, status in report.expected_embedded_questions.items():
        lines.append(f"- {label}: {status}")
    lines.extend(["", "## CONTROL vs TROPIC live mapping", ""])
    for item in report.live_proposals:
        lines.append(
            f"- [{item.arm}] {item.title} family={item.concept_family} coverage={item.coverage_class} "
            f"strict={item.strict_classification} alias={item.alias_classification} refs={len(item.knowledge_refs)}"
        )
    lines.extend(["", "## Notes", ""])
    lines.extend(f"- {note}" for note in report.notes)
    return "\n".join(lines) + "\n"


def write_artifacts(report: GroundTruthCoverageReport, directory: Path | None = None) -> tuple[Path, Path]:
    directory = directory or (Path(__file__).resolve().parents[3] / "experiments" / "results")
    directory.mkdir(parents=True, exist_ok=True)
    json_path = directory / "ground_truth_coverage_20260918T233032Z.json"
    md_path = directory / "ground_truth_coverage_20260918T233032Z_summary.md"
    json_path.write_text(json.dumps(sanitize(report.model_dump(mode="json")), indent=2))
    md_path.write_text(format_ground_truth_coverage_summary(report))
    return json_path, md_path


def main(argv: list[str] | None = None) -> int:
    del argv
    report = evaluate_ground_truth_coverage()
    json_path, md_path = write_artifacts(report)
    print(
        f"status=ok covered={report.covered_family_count} uncovered={report.uncovered_family_count} "
        f"repeatable={report.repeatable}"
    )
    print(f"wrote {json_path} {md_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
