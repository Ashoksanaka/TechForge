"""Live Gemini pilot scored against frozen-32 and Task 1.74 expanded GT.

Reuses Task 1.70 arms, provider, pacing, and matcher. Pytest does not call Gemini.
Not a CONTROL vs TROPIC winner.
"""

from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from app.ai.provider import LLMProvider
from app.ai.schemas import AIThreatProposal, utc_now
from app.evaluation.ai_alias_evaluation import evaluate_threat_proposals_with_reviewed_aliases
from app.evaluation.ai_ground_truth import items_for_scenario
from app.evaluation.ai_ground_truth_evaluation import evaluate_threat_proposals
from app.evaluation.ai_ground_truth_expansion import expanded_items_for_scenario
from app.evaluation.duplicates import tokenize
from app.evaluation.ground_truth_coverage import _live_family
from app.evaluation.kimi_run import sanitize
from app.evaluation.live_llm_pilot import (
    PILOT_SCENARIOS,
    ArmComparison,
    GroundTruthSlice,
    LiveArmResult,
    LiveLlmPilot,
    _gt_from_eval,
    _redact,
    _unevaluated_gt,
    default_results_dir,
    run_live_llm_pilot,
)

SCHEMA_VERSION = "live_llm_expanded_gt_pilot_v1"
PromptClass = Literal[
    "true_positive_candidate",
    "false_positive_candidate",
    "not_evaluable",
    "framework_mismatch",
    "reviewed_alias",
]
FAMILIES = (
    "jtag_debug",
    "uart_console",
    "firmware_update",
    "denial_of_service",
    "information_disclosure",
    "bus_tampering",
    "fault_injection",
    "side_channel",
    "memory_corruption",
    "firmware_storage",
)


class ProposalEvalRow(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scenario_id: str
    arm: str
    proposal_index: int
    framework: str
    title: str
    target: str
    attack_surface: str | None = None
    confidence: float
    evidence_refs: list[str] = Field(default_factory=list)
    knowledge_refs: list[str] = Field(default_factory=list)
    frozen_classification: str
    expanded_classification: str
    expanded_matched_id: str | None = None
    alias_classification: str | None = None
    reported_class: PromptClass
    concept_family: str
    closest_reviewed_concept: str | None = None
    evaluation_reason: str
    tropic_in_evidence: bool = False


class DualGroundTruth(BaseModel):
    model_config = ConfigDict(extra="forbid")

    frozen: GroundTruthSlice
    expanded: GroundTruthSlice


class ArmTotals(BaseModel):
    model_config = ConfigDict(extra="forbid")

    arm: str
    accepted_threats: int = 0
    rejected_threats: int = 0
    provider_failed_arms: int = 0
    expanded_tp: int = 0
    expanded_fp: int = 0
    expanded_not_evaluable: int = 0
    frozen_tp: int = 0
    frozen_fp: int = 0
    frozen_not_evaluable: int = 0
    framework_mismatch_count: int = 0
    reviewed_alias_count: int = 0
    evaluated_proposal_count: int = 0
    candidate_precision: float | None = None
    candidate_recall: float | None = None
    candidate_f1: float | None = None


class FamilyEvaluability(BaseModel):
    model_config = ConfigDict(extra="forbid")

    family: str
    live_count: int = 0
    frozen_evaluable: int = 0
    expanded_evaluable: int = 0
    still_not_evaluable: int = 0


class ProviderTelemetry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    request_count: int = 0
    http_status_counts: dict[str, int] = Field(default_factory=dict)
    failure_class_counts: dict[str, int] = Field(default_factory=dict)
    elapsed_ms_min: int | None = None
    elapsed_ms_max: int | None = None
    elapsed_ms_mean: float | None = None
    successful_requests: int = 0
    failed_requests: int = 0


class ExpandedScenarioResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scenario_id: str
    tropic_context: dict[str, Any] = Field(default_factory=dict)
    control: LiveArmResult
    tropic: LiveArmResult
    control_dual: DualGroundTruth
    tropic_dual: DualGroundTruth
    comparison: ArmComparison
    invariant: bool
    proposal_evals: list[ProposalEvalRow] = Field(default_factory=list)


class LiveLlmExpandedGtPilot(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    experiment_status: str
    provider: str
    model: str
    request_interval_seconds: float
    scenario_ids: list[str] = Field(default_factory=list)
    scenarios: list[ExpandedScenarioResult] = Field(default_factory=list)
    control_totals: ArmTotals
    tropic_totals: ArmTotals
    family_evaluability: list[FamilyEvaluability] = Field(default_factory=list)
    telemetry: ProviderTelemetry
    gateway_context_ok: bool = False
    gateway_counts_ok: bool = False
    fido_dma_excluded: bool = False
    invariants_ok: bool = False
    secrets_redacted: bool = True
    declared_winner: bool = False
    notes: list[str] = Field(default_factory=list)


def _proposals(arm: LiveArmResult) -> list[AIThreatProposal]:
    rows: list[AIThreatProposal] = []
    for item in arm.proposal_summaries:
        try:
            rows.append(AIThreatProposal.model_validate(item.sanitized))
        except Exception:
            continue
    return rows


def _score(scenario_id: str, proposals: list[AIThreatProposal], *, expanded: bool) -> GroundTruthSlice:
    refs = expanded_items_for_scenario(scenario_id) if expanded else items_for_scenario(scenario_id)
    first = evaluate_threat_proposals(scenario_id, proposals, references=refs)
    second = evaluate_threat_proposals(scenario_id, proposals, references=refs)
    replay = first.model_dump(mode="json") == second.model_dump(mode="json")
    return _gt_from_eval(first, replay)


def _closest(proposal: AIThreatProposal, scenario_id: str) -> str | None:
    best: tuple[int, str] | None = None
    have = tokenize(proposal.title)
    for ref in expanded_items_for_scenario(scenario_id):
        overlap = have & tokenize(ref.title)
        if best is None or len(overlap) > best[0]:
            best = (len(overlap), ref.id)
    if best is None or best[0] < 2:
        return None
    return best[1]


def _reported(expanded: str, alias_class: str | None) -> PromptClass:
    if expanded == "true_positive_candidate":
        return "true_positive_candidate"
    if expanded == "false_positive_candidate":
        return "false_positive_candidate"
    if alias_class == "framework_mismatch":
        return "framework_mismatch"
    if alias_class == "alias_match":
        return "reviewed_alias"
    return "not_evaluable"


def _reason(frozen: str, expanded: str, reported: PromptClass, matched: str | None) -> str:
    if reported == "true_positive_candidate":
        return f"Expanded reviewed_positive match {matched}."
    if reported == "false_positive_candidate":
        return f"Expanded reviewed_negative match {matched}."
    if reported == "framework_mismatch":
        return "Alias/framework layer reports framework_mismatch; expanded matcher is not_evaluable."
    if reported == "reviewed_alias":
        return "Reviewed alias coverage without a strict expanded matcher hit."
    if frozen == "not_evaluable" and expanded == "not_evaluable":
        return "Neither frozen nor expanded reviewed labels cover this proposal."
    return f"frozen={frozen} expanded={expanded}"


def _annotate_arm(scenario_id: str, arm: LiveArmResult) -> tuple[DualGroundTruth, list[ProposalEvalRow]]:
    if arm.skipped or arm.ai_output_status == "provider_failed":
        return DualGroundTruth(frozen=_unevaluated_gt(), expanded=_unevaluated_gt()), []
    proposals = _proposals(arm)
    frozen = arm.ground_truth if arm.ground_truth.evaluated else _score(scenario_id, proposals, expanded=False)
    expanded = _score(scenario_id, proposals, expanded=True)
    alias = evaluate_threat_proposals_with_reviewed_aliases(scenario_id, proposals, arm=arm.arm)
    rows: list[ProposalEvalRow] = []
    for index, proposal in enumerate(proposals):
        frozen_class = frozen.classifications[index] if index < len(frozen.classifications) else "not_evaluable"
        expanded_eval = evaluate_threat_proposals(
            scenario_id, [proposal], references=expanded_items_for_scenario(scenario_id)
        )
        eclass = expanded_eval.matches[0].classification
        ematch = expanded_eval.matches[0].matched_reference_id
        alias_class = alias.proposals[index].alias_classification if index < len(alias.proposals) else None
        reported = _reported(eclass, alias_class)
        tropic_ev = any(ref.startswith(("physical:", "software:", "fido:")) for ref in proposal.evidence_refs)
        rows.append(
            ProposalEvalRow(
                scenario_id=scenario_id,
                arm=arm.arm,
                proposal_index=index,
                framework=proposal.framework.value,
                title=proposal.title,
                target=proposal.target,
                attack_surface=proposal.attack_surface,
                confidence=proposal.confidence,
                evidence_refs=list(proposal.evidence_refs),
                knowledge_refs=list(proposal.knowledge_refs),
                frozen_classification=frozen_class,
                expanded_classification=eclass,
                expanded_matched_id=ematch,
                alias_classification=alias_class,
                reported_class=reported,
                concept_family=_live_family(proposal.title),
                closest_reviewed_concept=_closest(proposal, scenario_id),
                evaluation_reason=_reason(frozen_class, eclass, reported, ematch),
                tropic_in_evidence=tropic_ev,
            )
        )
    return DualGroundTruth(frozen=frozen, expanded=expanded), rows


def _arm_totals(name: str, rows: list[ExpandedScenarioResult]) -> ArmTotals:
    arms = [item.control if name == "control" else item.tropic for item in rows]
    evals = [row for item in rows for row in item.proposal_evals if row.arm == name]
    failed = sum(1 for arm in arms if arm.ai_output_status == "provider_failed" or arm.skipped)
    expanded_slices = [item.control_dual.expanded if name == "control" else item.tropic_dual.expanded for item in rows]
    frozen_slices = [item.control_dual.frozen if name == "control" else item.tropic_dual.frozen for item in rows]
    tp = sum(slice.true_positive_count or 0 for slice in expanded_slices if slice.evaluated)
    fp = sum(slice.false_positive_count or 0 for slice in expanded_slices if slice.evaluated)
    ne = sum(slice.not_evaluable_count or 0 for slice in expanded_slices if slice.evaluated)
    ftp = sum(slice.true_positive_count or 0 for slice in frozen_slices if slice.evaluated)
    ffp = sum(slice.false_positive_count or 0 for slice in frozen_slices if slice.evaluated)
    fne = sum(slice.not_evaluable_count or 0 for slice in frozen_slices if slice.evaluated)
    return ArmTotals(
        arm=name,
        accepted_threats=sum(arm.accepted_threat_count for arm in arms),
        rejected_threats=sum(arm.rejected_count for arm in arms),
        provider_failed_arms=failed,
        expanded_tp=tp,
        expanded_fp=fp,
        expanded_not_evaluable=ne,
        frozen_tp=ftp,
        frozen_fp=ffp,
        frozen_not_evaluable=fne,
        framework_mismatch_count=sum(1 for row in evals if row.reported_class == "framework_mismatch"),
        reviewed_alias_count=sum(1 for row in evals if row.reported_class == "reviewed_alias"),
        evaluated_proposal_count=tp + fp,
        candidate_precision=None,
        candidate_recall=None,
        candidate_f1=None,
    )


def _families(rows: list[ProposalEvalRow]) -> list[FamilyEvaluability]:
    out: list[FamilyEvaluability] = []
    for family in FAMILIES:
        items = [row for row in rows if row.concept_family == family]
        if family == "firmware_storage":
            items = [row for row in rows if "wear-out" in row.title.lower() or "wear out" in row.title.lower()]
        if family == "firmware_update":
            items = [row for row in rows if row.concept_family in {"firmware_update", "firmware_integrity"}]
        out.append(
            FamilyEvaluability(
                family=family,
                live_count=len(items),
                frozen_evaluable=sum(1 for row in items if row.frozen_classification != "not_evaluable"),
                expanded_evaluable=sum(1 for row in items if row.expanded_classification != "not_evaluable"),
                still_not_evaluable=sum(1 for row in items if row.expanded_classification == "not_evaluable"),
            )
        )
    return out


def _telemetry(pilot: LiveLlmPilot) -> ProviderTelemetry:
    records = [
        rec
        for scenario in pilot.scenarios
        for arm in (scenario.control, scenario.tropic)
        for rec in arm.request_results
    ]
    statuses = Counter("none" if rec.http_status is None else str(rec.http_status) for rec in records)
    fails = Counter(rec.failure_class for rec in records if rec.failure_class)
    times = [rec.elapsed_ms for rec in records]
    return ProviderTelemetry(
        request_count=len(records),
        http_status_counts=dict(statuses),
        failure_class_counts=dict(fails),
        elapsed_ms_min=min(times) if times else None,
        elapsed_ms_max=max(times) if times else None,
        elapsed_ms_mean=(sum(times) / len(times)) if times else None,
        successful_requests=sum(1 for rec in records if rec.success),
        failed_requests=sum(1 for rec in records if not rec.success),
    )


def _from_pilot(pilot: LiveLlmPilot) -> LiveLlmExpandedGtPilot:
    scenarios: list[ExpandedScenarioResult] = []
    for item in pilot.scenarios:
        control_dual, control_rows = _annotate_arm(item.scenario_id, item.control)
        tropic_dual, tropic_rows = _annotate_arm(item.scenario_id, item.tropic)
        scenarios.append(
            ExpandedScenarioResult(
                scenario_id=item.scenario_id,
                tropic_context=item.tropic_context.model_dump(mode="json"),
                control=item.control,
                tropic=item.tropic,
                control_dual=control_dual,
                tropic_dual=tropic_dual,
                comparison=item.comparison,
                invariant=item.invariant,
                proposal_evals=control_rows + tropic_rows,
            )
        )
    all_rows = [row for item in scenarios for row in item.proposal_evals]
    notes = list(pilot.notes) + [
        "Frozen-32 and expanded-52 scores are both reported. This is not a GT improvement score.",
        "CONTROL vs TROPIC is descriptive. declared_winner remains false.",
    ]
    return LiveLlmExpandedGtPilot(
        experiment_status=pilot.experiment_status,
        provider=pilot.provider,
        model=pilot.model,
        request_interval_seconds=pilot.request_interval_seconds,
        scenario_ids=list(pilot.scenario_ids),
        scenarios=scenarios,
        control_totals=_arm_totals("control", scenarios),
        tropic_totals=_arm_totals("tropic", scenarios),
        family_evaluability=_families(all_rows),
        telemetry=_telemetry(pilot),
        gateway_context_ok=pilot.gateway_context_ok,
        gateway_counts_ok=pilot.gateway_counts_ok,
        fido_dma_excluded=pilot.fido_dma_excluded,
        invariants_ok=pilot.invariants_ok,
        secrets_redacted=True,
        declared_winner=False,
        notes=notes,
    )


def run_live_llm_expanded_gt_pilot(
    provider: LLMProvider | None = None,
    *,
    write_files: bool = False,
    output_dir: Path | None = None,
) -> LiveLlmExpandedGtPilot:
    base = run_live_llm_pilot(provider, write_files=False)
    report = _from_pilot(base)
    if write_files:
        write_artifacts(report, output_dir or default_results_dir())
    return report


def format_expanded_gt_pilot_summary(report: LiveLlmExpandedGtPilot) -> str:
    c, t = report.control_totals, report.tropic_totals
    lines = [
        "# Live LLM expanded-GT pilot",
        "",
        "Same six Task 1.70 arms. Frozen-32 and expanded-52 evaluation of accepted threats only.",
        "Not a winner and not confirmed vulnerability detection.",
        "",
        f"schema={report.schema_version} status={report.experiment_status} provider={report.provider} model={report.model}",
        f"interval_s={report.request_interval_seconds} winner={report.declared_winner}",
        f"requests={report.telemetry.request_count} http={report.telemetry.http_status_counts} "
        f"elapsed_ms min/mean/max={report.telemetry.elapsed_ms_min}/{report.telemetry.elapsed_ms_mean}/{report.telemetry.elapsed_ms_max}",
        f"gateway_counts_ok={report.gateway_counts_ok} gateway_context_ok={report.gateway_context_ok} "
        f"invariants_ok={report.invariants_ok} fido_dma_excluded={report.fido_dma_excluded}",
        "",
        "## Frozen-32 vs expanded-52",
        "",
        f"- CONTROL frozen TP/FP/NE={c.frozen_tp}/{c.frozen_fp}/{c.frozen_not_evaluable} "
        f"expanded TP/FP/NE={c.expanded_tp}/{c.expanded_fp}/{c.expanded_not_evaluable} "
        f"evaluated={c.evaluated_proposal_count} aliases={c.reviewed_alias_count} framework_mismatch={c.framework_mismatch_count}",
        f"- TROPIC frozen TP/FP/NE={t.frozen_tp}/{t.frozen_fp}/{t.frozen_not_evaluable} "
        f"expanded TP/FP/NE={t.expanded_tp}/{t.expanded_fp}/{t.expanded_not_evaluable} "
        f"evaluated={t.evaluated_proposal_count} aliases={t.reviewed_alias_count} framework_mismatch={t.framework_mismatch_count}",
        f"- CONTROL accepted/rejected/provider_failed_arms={c.accepted_threats}/{c.rejected_threats}/{c.provider_failed_arms}",
        f"- TROPIC accepted/rejected/provider_failed_arms={t.accepted_threats}/{t.rejected_threats}/{t.provider_failed_arms}",
        "",
        "## Family evaluability (this run)",
        "",
    ]
    for item in report.family_evaluability:
        lines.append(
            f"- {item.family}: live={item.live_count} frozen_evaluable={item.frozen_evaluable} "
            f"expanded_evaluable={item.expanded_evaluable} still_ne={item.still_not_evaluable}"
        )
    lines.extend(["", "## Arms", ""])
    for scenario in report.scenarios:
        lines.append(f"### {scenario.scenario_id}")
        ctx = scenario.tropic_context
        lines.append(
            f"TROPIC context: candidates={ctx.get('candidate_count')} applicable={ctx.get('applicable_count')} "
            f"direct={ctx.get('direct_count')} conditional={ctx.get('conditional_count')} "
            f"not_relevant={ctx.get('not_relevant_count')} unresolved={ctx.get('unresolved_count')} "
            f"leakage={ctx.get('leakage_count')} ids={ctx.get('context_record_ids')}"
        )
        for arm in (scenario.control, scenario.tropic):
            lines.append(
                f"- {arm.arm}: status={arm.ai_output_status} skipped={arm.skipped} requests={arm.request_count} "
                f"accepted_threats={arm.accepted_threat_count} rejected={arm.rejected_count} invariant={arm.invariant}"
            )
        for row in scenario.proposal_evals:
            lines.append(
                f"  - [{row.arm}] {row.title} family={row.concept_family} frozen={row.frozen_classification} "
                f"expanded={row.expanded_classification} reported={row.reported_class} closest={row.closest_reviewed_concept}"
            )
        lines.append("")
    lines.extend(["## Notes", ""])
    lines.extend(f"- {note}" for note in report.notes)
    return "\n".join(lines) + "\n"


def write_artifacts(report: LiveLlmExpandedGtPilot, directory: Path) -> tuple[Path, Path]:
    directory.mkdir(parents=True, exist_ok=True)
    stamp = utc_now().strftime("%Y%m%dT%H%M%SZ")
    json_path = directory / f"live_llm_expanded_gt_pilot_{stamp}.json"
    md_path = directory / f"live_llm_expanded_gt_pilot_{stamp}_summary.md"
    if json_path.exists() or md_path.exists():
        stamp = utc_now().strftime("%Y%m%dT%H%M%S%fZ")
        json_path = directory / f"live_llm_expanded_gt_pilot_{stamp}.json"
        md_path = directory / f"live_llm_expanded_gt_pilot_{stamp}_summary.md"
    payload = _redact(report.model_dump(mode="json"))
    blob = json.dumps(payload, indent=2)
    json_path.write_text(blob)
    md_path.write_text(format_expanded_gt_pilot_summary(report))
    return json_path, md_path


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    out_dir = Path(args[0]) if args else default_results_dir()
    report = run_live_llm_expanded_gt_pilot(write_files=True, output_dir=out_dir)
    print(
        f"status={report.experiment_status} provider={report.provider} model={report.model} "
        f"requests={report.telemetry.request_count} winner={report.declared_winner}"
    )
    return 0 if report.experiment_status != "configuration_failed" else 2


if __name__ == "__main__":
    raise SystemExit(main())
