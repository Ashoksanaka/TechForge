"""Holdout evaluation of the frozen Task 1.58 applicability filter.

Labels are reviewed from architecture evidence and TROPIC metadata, not from
filter output. This is not vulnerability-detection accuracy or catalog-wide
ground truth. not_retrieved is not not_relevant.
Unresolved is not not_relevant.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from app.ai.knowledge import architecture_capabilities, retrieve_tropic_knowledge
from app.evaluation.metrics import quality_rate
from app.evaluation.tropic_retrieval_evaluation import _build_model
from app.knowledge.tropic.applicability import filter_tropic_applicability
from app.knowledge.tropic.models import TropicAdRecord
from app.knowledge.tropic.overlay import load_tropic_overlay
from app.knowledge.tropic.retrieve import TropicKnowledgeContext, TropicKnowledgeHit

SCHEMA_VERSION = "tropic_applicability_holdout_v1"
Classification = Literal["direct", "conditional", "not_relevant", "unresolved"]
RuleFamily = Literal[
    "jtag_debug",
    "bus_peripheral",
    "firmware_bootloader",
    "dma_exclusion",
    "fido_exclusion",
    "crypto_exclusion",
    "cache_exclusion",
]
_CLASSES: tuple[Classification, ...] = ("direct", "conditional", "not_relevant", "unresolved")


class HoldoutReference(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scenario_id: str
    record_id: str
    architecture_concept: str
    expected_classification: Classification
    review_rationale: str = Field(min_length=1)
    holdout_reason: str = Field(min_length=1)
    rule_family: RuleFamily


class HoldoutApplicabilityResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scenario_id: str
    record_id: str
    architecture_concept: str
    expected_classification: Classification
    actual_classification: Classification
    correct: bool
    retrieved: bool
    review_rationale: str
    holdout_reason: str
    rule_family: str
    mismatch_reason: str = ""


class RuleFamilyResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    family: str
    status: Literal["evaluated", "not_evaluated"]
    holdout_count: int = 0
    correct_count: int = 0
    accuracy: float | None = None


class TropicApplicabilityHoldoutReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    holdout_count: int
    correct_count: int
    incorrect_count: int
    accuracy: float | None = None
    direct_precision: float | None = None
    direct_recall: float | None = None
    conditional_precision: float | None = None
    conditional_recall: float | None = None
    not_relevant_precision: float | None = None
    not_relevant_recall: float | None = None
    confusion_matrix: dict[str, dict[str, int]] = Field(default_factory=dict)
    rule_families: list[RuleFamilyResult] = Field(default_factory=list)
    repeatable: bool
    results: list[HoldoutApplicabilityResult] = Field(default_factory=list)


HOLDOUT_REFERENCES: tuple[HoldoutReference, ...] = (
    HoldoutReference(
        scenario_id="firmware_update",
        record_id="software:mal_firmw",
        architecture_concept="Firmware Update",
        expected_classification="direct",
        review_rationale=(
            "AD is malicious firmware / firmware-image verification on Firmware RoT and NVM. "
            "The firmware_update architecture has a firmware update path and flash storage."
        ),
        holdout_reason="Firmware-family AD that was never in the Task 1.56 v2 development labels.",
        rule_family="firmware_bootloader",
    ),
    HoldoutReference(
        scenario_id="firmware_update",
        record_id="physical:uv_erase",
        architecture_concept="Firmware storage",
        expected_classification="conditional",
        review_rationale=(
            "AD modifies flash/memory protection bits. Firmware flash exists, but UV illumination "
            "is an extra physical assumption not represented in the architecture."
        ),
        holdout_reason="Unseen Memory/flash AD in the firmware-storage concept; not used to write 1.58 rules.",
        rule_family="firmware_bootloader",
    ),
    HoldoutReference(
        scenario_id="debug_interfaces",
        record_id="physical:fi_voltage_instructionskip",
        architecture_concept="JTAG",
        expected_classification="conditional",
        review_rationale=(
            "AD is voltage-glitch instruction skip on a controller implementation. The architecture "
            "has an MCU and JTAG/UART, but fault injection is an extra assumption and the AD is not a JTAG AD."
        ),
        holdout_reason="Debug/FI family holdout that is not fi_dbg, attack_15, or jtag_reactivation.",
        rule_family="jtag_debug",
    ),
    HoldoutReference(
        scenario_id="debug_interfaces",
        record_id="fido:sca_sk_emfi",
        architecture_concept="JTAG",
        expected_classification="not_relevant",
        review_rationale=(
            "AD is a SoloKey EMFI attack on a USB stack. The debug_interfaces architecture has JTAG/UART "
            "and no FIDO authenticator or USB stack."
        ),
        holdout_reason="FIDO exclusion on an unseen SoloKey record, not the 1.58 DMA or sca_* development set.",
        rule_family="fido_exclusion",
    ),
    HoldoutReference(
        scenario_id="peripheral_gateway",
        record_id="software:evict_reload",
        architecture_concept="SPI/I2C",
        expected_classification="not_relevant",
        review_rationale=(
            "AD is a cache/shared-memory eviction attack. The architecture is a sensor SPI/I2C path "
            "with no shared cache or DMA."
        ),
        holdout_reason="Negative control distinct from software:bus_contention DMA leakage.",
        rule_family="cache_exclusion",
    ),
    HoldoutReference(
        scenario_id="connected_sensor_gateway",
        record_id="software:data_extraction",
        architecture_concept="Firmware Update",
        expected_classification="not_relevant",
        review_rationale=(
            "AD is side-channel extraction on a cryptographic operation. The gateway has MCU/firmware "
            "but no cryptographic engine or crypto operation in the architecture."
        ),
        holdout_reason="Unseen crypto-SCA AD; PID/debug overlap must not make it directly applicable.",
        rule_family="crypto_exclusion",
    ),
)


def evaluate_tropic_applicability_holdout() -> TropicApplicabilityHoldoutReport:
    first = [_evaluate_item(item) for item in HOLDOUT_REFERENCES]
    second = [_evaluate_item(item) for item in HOLDOUT_REFERENCES]
    repeatable = first == second
    return _aggregate(first, repeatable)


def _evaluate_item(item: HoldoutReference) -> HoldoutApplicabilityResult:
    model = _build_model(item.scenario_id)
    overlay = load_tropic_overlay()
    record = overlay.get_record(item.record_id)
    if record is None:
        raise KeyError(f"Holdout record missing from overlay: {item.record_id}")
    candidates = retrieve_tropic_knowledge(model)
    retrieved = item.record_id in candidates.record_ids()
    filtered = filter_tropic_applicability(
        architecture_capabilities(model),
        TropicKnowledgeContext(hits=[_hit_from_record(record)]),
        overlay,
    )
    actual: Classification = filtered.decisions[0].classification
    correct = actual == item.expected_classification
    mismatch = ""
    if not retrieved:
        mismatch = "not_retrieved"
    if not correct:
        detail = f"expected {item.expected_classification}, filter returned {actual}"
        mismatch = f"{mismatch}; {detail}".strip("; ") if mismatch else detail
    return HoldoutApplicabilityResult(
        scenario_id=item.scenario_id,
        record_id=item.record_id,
        architecture_concept=item.architecture_concept,
        expected_classification=item.expected_classification,
        actual_classification=actual,
        correct=correct,
        retrieved=retrieved,
        review_rationale=item.review_rationale,
        holdout_reason=item.holdout_reason,
        rule_family=item.rule_family,
        mismatch_reason=mismatch,
    )


def _hit_from_record(record: TropicAdRecord) -> TropicKnowledgeHit:
    return TropicKnowledgeHit(
        record_id=record.id,
        attack=record.attack,
        defenses=[f"{item.policy}: {', '.join(item.mechanisms)}".rstrip(": ") for item in record.defenses],
        surface_labels=list(record.surface_labels),
        vector_labels=list(record.vector_labels),
        pids=list(record.pids),
        tids=list(record.tids),
        cve=list(record.cve),
        cwe=list(record.cwe),
        capec=list(record.capec),
        provenance=record.provenance,
        reasons=[],
    )


def _aggregate(results: list[HoldoutApplicabilityResult], repeatable: bool) -> TropicApplicabilityHoldoutReport:
    matrix = {expected: {actual: 0 for actual in _CLASSES} for expected in _CLASSES}
    for item in results:
        matrix[item.expected_classification][item.actual_classification] += 1
    correct = sum(1 for item in results if item.correct)
    return TropicApplicabilityHoldoutReport(
        holdout_count=len(results),
        correct_count=correct,
        incorrect_count=len(results) - correct,
        accuracy=quality_rate(correct, len(results)),
        direct_precision=_precision(results, "direct"),
        direct_recall=_recall(results, "direct"),
        conditional_precision=_precision(results, "conditional"),
        conditional_recall=_recall(results, "conditional"),
        not_relevant_precision=_precision(results, "not_relevant"),
        not_relevant_recall=_recall(results, "not_relevant"),
        confusion_matrix=matrix,
        rule_families=_rule_families(results),
        repeatable=repeatable,
        results=results,
    )


def _precision(results: list[HoldoutApplicabilityResult], label: Classification) -> float | None:
    predicted = [item for item in results if item.actual_classification == label]
    return quality_rate(sum(1 for item in predicted if item.expected_classification == label), len(predicted))


def _recall(results: list[HoldoutApplicabilityResult], label: Classification) -> float | None:
    expected = [item for item in results if item.expected_classification == label]
    return quality_rate(sum(1 for item in expected if item.actual_classification == label), len(expected))


def _rule_families(results: list[HoldoutApplicabilityResult]) -> list[RuleFamilyResult]:
    families = (
        "jtag_debug",
        "bus_peripheral",
        "firmware_bootloader",
        "dma_exclusion",
        "fido_exclusion",
    )
    rows: list[RuleFamilyResult] = []
    for family in families:
        subset = [item for item in results if item.rule_family == family]
        if not subset:
            rows.append(RuleFamilyResult(family=family, status="not_evaluated"))
            continue
        correct = sum(1 for item in subset if item.correct)
        rows.append(
            RuleFamilyResult(
                family=family,
                status="evaluated",
                holdout_count=len(subset),
                correct_count=correct,
                accuracy=quality_rate(correct, len(subset)),
            )
        )
    return rows
