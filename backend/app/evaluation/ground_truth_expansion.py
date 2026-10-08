"""Task 1.74 expansion evaluation: frozen vs expanded GT, offline live remap.

Does not call live LLM. Does not change Task 1.70 artifacts. Matcher algorithm
is unchanged; only the reference catalog grows for the expansion path.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from app.ai.schemas import AIThreatProposal
from app.evaluation.ai_ground_truth import (
    FROZEN_REVIEWED_THREAT_CONCEPT_IDS,
    REVIEWED_THREAT_CONCEPTS,
    TASK_1_66_ITEM_IDS,
)
from app.evaluation.ai_ground_truth_evaluation import evaluate_threat_proposals
from app.evaluation.ai_ground_truth_expansion import (
    EXPANDED_REVIEWED_THREAT_CONCEPTS,
    EXPANSION_FAMILY_IDS,
    SCHEMA_VERSION as EXPANSION_SCHEMA,
    TASK_1_74_EXPANSION_ITEM_IDS,
    TASK_1_74_EXPANSION_ITEMS,
    expanded_items_for_scenario,
    validate_expansion_against_models,
)
from app.evaluation.ground_truth_coverage import evaluate_ground_truth_coverage
from app.evaluation.kimi_run import sanitize

SCHEMA_VERSION = "ground_truth_expansion_eval_v1"
ARTIFACT_RELATIVE = Path("experiments/results/live_llm_pilot_20260918T233032Z.json")
LiveBucket = Literal[
    "already_resolvable",
    "newly_resolved_positive",
    "newly_evaluable_negative",
    "framework_mismatch",
    "still_not_evaluable",
]


class LiveRemapRow(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scenario_id: str
    arm: str
    proposal_id: str
    title: str
    framework: str
    target: str
    frozen_classification: str
    expanded_classification: str
    expanded_matched_id: str | None = None
    bucket: LiveBucket


class CatalogCounts(BaseModel):
    model_config = ConfigDict(extra="forbid")

    total_items: int
    reviewed_positive: int
    reviewed_negative: int
    not_reviewed: int


class CoverageSlice(BaseModel):
    model_config = ConfigDict(extra="forbid")

    concept_family_coverage: float | None
    threat_instance_coverage: float | None
    scenario_coverage: float | None
    embedded_concept_coverage: float | None
    covered_family_count: int
    partially_covered_family_count: int
    uncovered_family_count: int


class GroundTruthExpansionReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    expansion_schema: str = EXPANSION_SCHEMA
    frozen_item_count: int
    expansion_item_count: int
    frozen_catalog: CatalogCounts
    expanded_catalog: CatalogCounts
    frozen_coverage: CoverageSlice
    expanded_coverage: CoverageSlice
    live_rows: list[LiveRemapRow] = Field(default_factory=list)
    newly_resolved_positive_count: int = 0
    newly_evaluable_negative_count: int = 0
    already_resolvable_count: int = 0
    still_not_evaluable_count: int = 0
    frozen_true_positive_count: int = 0
    expanded_true_positive_count: int = 0
    expanded_false_positive_count: int = 0
    repeatable: bool
    passed: bool
    notes: list[str] = Field(default_factory=list)


def _counts(items) -> CatalogCounts:
    return CatalogCounts(
        total_items=len(items),
        reviewed_positive=sum(1 for item in items if item.review_category == "reviewed_positive"),
        reviewed_negative=sum(1 for item in items if item.review_category == "reviewed_negative"),
        not_reviewed=sum(1 for item in items if item.review_category == "not_reviewed"),
    )


def _slice(report) -> CoverageSlice:
    return CoverageSlice(
        concept_family_coverage=report.concept_family_coverage,
        threat_instance_coverage=report.threat_instance_coverage,
        scenario_coverage=report.scenario_coverage,
        embedded_concept_coverage=report.embedded_concept_coverage,
        covered_family_count=report.covered_family_count,
        partially_covered_family_count=report.partially_covered_family_count,
        uncovered_family_count=report.uncovered_family_count,
    )


def _bucket(frozen: str, expanded: str) -> LiveBucket:
    if frozen == "true_positive_candidate":
        return "already_resolvable"
    if expanded == "true_positive_candidate":
        return "newly_resolved_positive"
    if expanded == "false_positive_candidate":
        return "newly_evaluable_negative"
    if frozen == "not_evaluable" and expanded == "not_evaluable":
        return "still_not_evaluable"
    return "still_not_evaluable"


def _load_live(path: Path | None = None) -> list[tuple[str, str, AIThreatProposal, str]]:
    source = path
    if source is None:
        here = Path(__file__).resolve()
        for candidate in (here.parents[3] / ARTIFACT_RELATIVE, Path.cwd() / ARTIFACT_RELATIVE):
            if candidate.is_file():
                source = candidate
                break
    if source is None or not source.is_file():
        return []
    payload = json.loads(source.read_text())
    rows: list[tuple[str, str, AIThreatProposal, str]] = []
    for item in payload.get("scenarios") or []:
        for arm in ("control", "tropic"):
            for index, summary in enumerate(item[arm].get("proposal_summaries") or []):
                proposal = AIThreatProposal.model_validate(summary.get("sanitized") or summary)
                pid = f"{item['scenario_id']}:{arm}:{index}"
                rows.append((item["scenario_id"], arm, proposal, pid))
    return rows


def evaluate_ground_truth_expansion(path: Path | None = None) -> GroundTruthExpansionReport:
    first = _evaluate_once(path)
    second = _evaluate_once(path)
    repeatable = first.model_dump(mode="json") == second.model_dump(mode="json")
    expansion_ok = not validate_expansion_against_models()
    frozen_ok = (
        len(FROZEN_REVIEWED_THREAT_CONCEPT_IDS) == 32
        and tuple(item.id for item in REVIEWED_THREAT_CONCEPTS) == FROZEN_REVIEWED_THREAT_CONCEPT_IDS
        and TASK_1_66_ITEM_IDS == FROZEN_REVIEWED_THREAT_CONCEPT_IDS[:19]
    )
    return first.model_copy(update={"repeatable": repeatable, "passed": repeatable and expansion_ok and frozen_ok})


def _evaluate_once(path: Path | None) -> GroundTruthExpansionReport:
    frozen_cov = evaluate_ground_truth_coverage()
    expanded_cov = evaluate_ground_truth_coverage(
        gt_items=EXPANDED_REVIEWED_THREAT_CONCEPTS,
        extra_family_ids=EXPANSION_FAMILY_IDS,
    )
    live = _load_live(path)
    rows: list[LiveRemapRow] = []
    frozen_tp = expanded_tp = expanded_fp = 0
    for scenario_id, arm, proposal, pid in live:
        frozen = evaluate_threat_proposals(scenario_id, [proposal])
        expanded = evaluate_threat_proposals(
            scenario_id, [proposal], references=expanded_items_for_scenario(scenario_id)
        )
        fclass = frozen.matches[0].classification
        eclass = expanded.matches[0].classification
        if fclass == "true_positive_candidate":
            frozen_tp += 1
        if eclass == "true_positive_candidate":
            expanded_tp += 1
        if eclass == "false_positive_candidate":
            expanded_fp += 1
        rows.append(
            LiveRemapRow(
                scenario_id=scenario_id,
                arm=arm,
                proposal_id=pid,
                title=proposal.title,
                framework=proposal.framework.value,
                target=proposal.target,
                frozen_classification=fclass,
                expanded_classification=eclass,
                expanded_matched_id=expanded.matches[0].matched_reference_id,
                bucket=_bucket(fclass, eclass),
            )
        )

    def _n(kind: str) -> int:
        return sum(1 for item in rows if item.bucket == kind)

    return GroundTruthExpansionReport(
        frozen_item_count=len(REVIEWED_THREAT_CONCEPTS),
        expansion_item_count=len(TASK_1_74_EXPANSION_ITEMS),
        frozen_catalog=_counts(REVIEWED_THREAT_CONCEPTS),
        expanded_catalog=_counts(EXPANDED_REVIEWED_THREAT_CONCEPTS),
        frozen_coverage=_slice(frozen_cov),
        expanded_coverage=_slice(expanded_cov),
        live_rows=rows,
        newly_resolved_positive_count=_n("newly_resolved_positive"),
        newly_evaluable_negative_count=_n("newly_evaluable_negative"),
        already_resolvable_count=_n("already_resolvable"),
        still_not_evaluable_count=_n("still_not_evaluable"),
        frozen_true_positive_count=frozen_tp,
        expanded_true_positive_count=expanded_tp,
        expanded_false_positive_count=expanded_fp,
        repeatable=False,
        passed=False,
        notes=[
            "Frozen 32-item baseline is unchanged. Expansion labels are additive.",
            "Expanded matches are benchmark representativeness, not AI improvement.",
            "Fault injection, SCA, DMA, cache, secure boot, and root of trust are not reviewed positives on these eight fixtures.",
        ],
    )


def format_expansion_summary(report: GroundTruthExpansionReport) -> str:
    f = report.frozen_coverage
    e = report.expanded_coverage
    lines = [
        "# Ground-truth expansion (Task 1.74)",
        "",
        "Additive reviewed labels for measured embedded-security gaps. Not a claim that expanding labels improves the AI.",
        "",
        f"schema={report.schema_version} expansion={report.expansion_schema} repeatable={report.repeatable} passed={report.passed}",
        f"frozen_items={report.frozen_item_count} expansion_items={report.expansion_item_count} "
        f"expanded_total={report.expanded_catalog.total_items}",
        f"frozen +/−/? = {report.frozen_catalog.reviewed_positive}/{report.frozen_catalog.reviewed_negative}/{report.frozen_catalog.not_reviewed}",
        f"expanded +/−/? = {report.expanded_catalog.reviewed_positive}/{report.expanded_catalog.reviewed_negative}/{report.expanded_catalog.not_reviewed}",
        "",
        "## Before / after coverage (benchmark representativeness)",
        "",
        f"- concept_family: {f.concept_family_coverage} → {e.concept_family_coverage}",
        f"- threat_instance: {f.threat_instance_coverage} → {e.threat_instance_coverage}",
        f"- scenario: {f.scenario_coverage} → {e.scenario_coverage}",
        f"- embedded_family: {f.embedded_concept_coverage} → {e.embedded_concept_coverage}",
        f"- covered families: {f.covered_family_count} → {e.covered_family_count}",
        "",
        "## Task 1.70 live remap (offline, original artifact unchanged)",
        "",
        f"- frozen TP={report.frozen_true_positive_count} expanded TP={report.expanded_true_positive_count} expanded FP={report.expanded_false_positive_count}",
        f"- already_resolvable={report.already_resolvable_count}",
        f"- newly_resolved_positive={report.newly_resolved_positive_count}",
        f"- newly_evaluable_negative={report.newly_evaluable_negative_count}",
        f"- still_not_evaluable={report.still_not_evaluable_count}",
        "",
        "### Proposals",
        "",
    ]
    for item in report.live_rows:
        lines.append(
            f"- [{item.arm}] {item.title} frozen={item.frozen_classification} "
            f"expanded={item.expanded_classification} bucket={item.bucket} match={item.expanded_matched_id or 'none'}"
        )
    remaining = [item.title for item in report.live_rows if item.bucket == "still_not_evaluable"]
    lines.extend(["", "### Still uncovered / not_evaluable live concepts", ""])
    if remaining:
        lines.extend(f"- {title}" for title in remaining)
    else:
        lines.append("- (none)")
    lines.extend(
        [
            "",
            "## Research split",
            "",
            "Newly resolved positives are gaps that were missing reviewed architecture-supported labels (DoS, firmware disclosure, mixed-framework JTAG, UART command injection).",
            "Newly evaluable negatives are concepts the eight fixtures cannot support as positives (fault injection, SCA).",
            "Remaining not_evaluable items lack a reviewed positive or negative that the matcher can align (memory corruption, flash wear-out).",
            "This does not claim the AI improved.",
            "",
            "## Notes",
            "",
        ]
    )
    lines.extend(f"- {note}" for note in report.notes)
    return "\n".join(lines) + "\n"


def write_artifacts(report: GroundTruthExpansionReport, directory: Path | None = None) -> tuple[Path, Path]:
    directory = directory or (Path(__file__).resolve().parents[3] / "experiments" / "results")
    directory.mkdir(parents=True, exist_ok=True)
    json_path = directory / "ground_truth_expansion_20260918T233032Z.json"
    md_path = directory / "ground_truth_expansion_20260918T233032Z_summary.md"
    json_path.write_text(json.dumps(sanitize(report.model_dump(mode="json")), indent=2))
    md_path.write_text(format_expansion_summary(report))
    return json_path, md_path


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    source = Path(args[0]) if args else None
    report = evaluate_ground_truth_expansion(source)
    json_path, md_path = write_artifacts(report)
    print(
        f"status=ok expansion_items={report.expansion_item_count} "
        f"new_tp={report.newly_resolved_positive_count} still_ne={report.still_not_evaluable_count} "
        f"passed={report.passed}"
    )
    print(f"wrote {json_path} {md_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
