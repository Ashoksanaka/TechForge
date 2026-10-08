"""Offline forensic diagnostics for Task 1.70 live Gemini threat proposals.

Explains not_evaluable against the reviewed ground-truth slice using the
existing matcher dimensions. Does not call live LLMs and does not change
matcher or ground-truth labels.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from app.ai.schemas import AIThreatProposal
from app.evaluation.ai_ground_truth import (
    architecture_model,
    entity_exists,
    evidence_ids,
    items_for_scenario,
)
from app.evaluation.ai_ground_truth_evaluation import (
    _concept_ok,
    _framework_ok,
    _proposal_id,
    _surface_ok,
    _target_ok,
    classify_proposal,
    match_reference,
)
from app.evaluation.duplicates import tokenize
from app.evaluation.kimi_run import sanitize
from app.model.enums import ThreatFramework

SCHEMA_VERSION = "live_llm_diagnostics_v1"
ARTIFACT_RELATIVE = Path("experiments/results/live_llm_pilot_20260918T233032Z.json")
_SKIP_REASON = "historical Task 1.70 live LLM artifact not available in this test environment"
_TROPIC_PREFIXES = ("physical:", "software:", "fido:")
RejectionReason = Literal[
    "framework_mismatch",
    "target_mismatch",
    "attack_surface_mismatch",
    "concept_mismatch",
    "insufficient_token_overlap",
    "multiple_dimension_mismatch",
    "ground_truth_not_covering_concept",
    "matcher_not_evaluable",
]
CoverageClass = Literal[
    "matched_positive",
    "reviewed_negative",
    "uncovered_concept",
    "unsupported_target",
    "too_vague",
]
Attribution = Literal["valid_context_reference", "invalid_context_reference", "no_knowledge_reference"]


class GroundTruthComparison(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ground_truth_id: str
    review_category: str
    framework_match: bool
    target_match: bool
    attack_surface_match: bool
    concept_match: bool
    overlap_tokens: list[str] = Field(default_factory=list)
    final_match: bool
    rejection_reasons: list[RejectionReason] = Field(default_factory=list)


class DiagnosticFlags(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_is_known_entity: bool
    target_is_known_attack_surface: bool
    evidence_refs_valid: bool
    knowledge_refs_valid: bool
    framework_known: bool
    concept_has_reviewed_reference: bool
    concept_is_not_reviewed: bool
    architecture_supported_target: bool


class LiveProposalDiagnostic(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scenario_id: str
    arm: Literal["control", "tropic"]
    proposal_id: str
    title: str
    framework: str
    target: str
    attack_surface: str | None = None
    knowledge_refs: list[str] = Field(default_factory=list)
    evidence_refs: list[str] = Field(default_factory=list)
    gt_classification: str
    matched_ground_truth_ids: list[str] = Field(default_factory=list)
    closest_ground_truth_id: str | None = None
    closest_overlap_tokens: list[str] = Field(default_factory=list)
    closest_matching_dimensions: list[str] = Field(default_factory=list)
    rejection_reasons: list[RejectionReason] = Field(default_factory=list)
    coverage_class: CoverageClass
    attribution: Attribution
    comparisons: list[GroundTruthComparison] = Field(default_factory=list)
    diagnostic_flags: DiagnosticFlags


class ArmDiagnostic(BaseModel):
    model_config = ConfigDict(extra="forbid")

    arm: Literal["control", "tropic"]
    accepted_threats: int
    not_evaluable: int
    matching_reviewed_concept: int
    knowledge_ref_proposals: int
    valid_knowledge_refs: int
    invalid_knowledge_refs: int
    titles: list[str] = Field(default_factory=list)


class AggregateDiagnostic(BaseModel):
    model_config = ConfigDict(extra="forbid")

    total_accepted_threats: int
    total_not_evaluable: int
    total_false_positive_candidates: int
    total_true_positive_candidates: int
    framework_matches: int
    target_matches: int
    surface_matches: int
    concept_matches: int
    target_mismatch_count: int
    framework_mismatch_count: int
    concept_mismatch_count: int
    multiple_mismatch_count: int
    ground_truth_coverage_gap_count: int
    valid_knowledge_refs: int
    invalid_knowledge_refs: int
    architecture_supported_targets: int
    tropic_only_titles: list[str] = Field(default_factory=list)
    common_normalized_concepts: list[str] = Field(default_factory=list)


class ScenarioDiagnostic(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scenario_id: str
    control: ArmDiagnostic
    tropic: ArmDiagnostic
    proposals: list[LiveProposalDiagnostic] = Field(default_factory=list)
    aggregate: AggregateDiagnostic


class LiveLlmDiagnostics(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    source_artifact: str
    scenarios: list[ScenarioDiagnostic] = Field(default_factory=list)
    aggregate: AggregateDiagnostic
    declared_winner: bool = False
    notes: list[str] = Field(default_factory=list)


def artifact_path() -> Path:
    here = Path(__file__).resolve()
    candidates = [
        here.parents[3] / ARTIFACT_RELATIVE,
        Path.cwd() / ARTIFACT_RELATIVE,
        Path("/app").parent / ARTIFACT_RELATIVE,
    ]
    for path in candidates:
        if path.is_file():
            return path
    raise FileNotFoundError(_SKIP_REASON)


def _overlap(proposal: AIThreatProposal, title: str, description: str) -> list[str]:
    left = tokenize(proposal.title) | tokenize(proposal.description)
    right = tokenize(title) | tokenize(description)
    return sorted(left & right)


def _comparison(proposal: AIThreatProposal, ref) -> GroundTruthComparison:
    framework = _framework_ok(proposal, ref)
    target = _target_ok(proposal, ref)
    surface = _surface_ok(proposal, ref)
    concept = _concept_ok(proposal, ref)
    overlap = _overlap(proposal, ref.title, ref.description)
    reasons: list[RejectionReason] = []
    if not framework:
        reasons.append("framework_mismatch")
    if not target:
        reasons.append("target_mismatch")
    if not surface:
        reasons.append("attack_surface_mismatch")
    if not concept:
        reasons.append("concept_mismatch")
        if len(overlap) < 2:
            reasons.append("insufficient_token_overlap")
    fails = sum(1 for item in (framework, target, surface, concept) if not item)
    if fails >= 2:
        reasons.append("multiple_dimension_mismatch")
    matched = match_reference(proposal, ref)
    if not matched and not reasons:
        reasons.append("matcher_not_evaluable")
    return GroundTruthComparison(
        ground_truth_id=ref.id,
        review_category=ref.review_category,
        framework_match=framework,
        target_match=target,
        attack_surface_match=surface,
        concept_match=concept,
        overlap_tokens=overlap,
        final_match=matched,
        rejection_reasons=reasons,
    )


def _proposal_reasons(comparisons: list[GroundTruthComparison], classification: str) -> list[RejectionReason]:
    if classification != "not_evaluable":
        return []
    if not comparisons:
        return ["ground_truth_not_covering_concept", "matcher_not_evaluable"]
    any_framework = any(item.framework_match for item in comparisons)
    any_target = any(item.target_match for item in comparisons)
    any_surface = any(item.attack_surface_match for item in comparisons)
    any_concept = any(item.concept_match for item in comparisons)
    any_overlap = any(len(item.overlap_tokens) >= 2 for item in comparisons)
    reasons: list[RejectionReason] = ["matcher_not_evaluable"]
    if not any_concept:
        reasons.append("concept_mismatch")
    if not any_overlap:
        reasons.append("insufficient_token_overlap")
        reasons.append("ground_truth_not_covering_concept")
    if not any_target:
        reasons.append("target_mismatch")
    if not any_framework:
        reasons.append("framework_mismatch")
    if not any_surface:
        reasons.append("attack_surface_mismatch")
    dimension_fails = sum(1 for ok in (any_framework, any_target, any_surface, any_concept) if not ok)
    if dimension_fails >= 2:
        reasons.append("multiple_dimension_mismatch")
    return list(dict.fromkeys(reasons))


def _closest(comparisons: list[GroundTruthComparison]) -> tuple[str | None, list[str], list[str]]:
    ranked = sorted(comparisons, key=lambda item: (len(item.overlap_tokens), item.concept_match), reverse=True)
    if not ranked or len(ranked[0].overlap_tokens) < 2:
        return None, [], []
    best = ranked[0]
    dims = [
        name
        for name, ok in (
            ("framework", best.framework_match),
            ("target", best.target_match),
            ("attack_surface", best.attack_surface_match),
            ("concept", best.concept_match),
        )
        if ok
    ]
    return best.ground_truth_id, best.overlap_tokens, dims


def _attribution(knowledge_refs: list[str], context_ids: list[str]) -> Attribution:
    if not knowledge_refs:
        return "no_knowledge_reference"
    context = set(context_ids)
    if all(ref in context for ref in knowledge_refs):
        return "valid_context_reference"
    return "invalid_context_reference"


def _coverage(classification: str, flags: DiagnosticFlags, token_count: int) -> CoverageClass:
    if classification == "true_positive_candidate":
        return "matched_positive"
    if classification == "false_positive_candidate":
        return "reviewed_negative"
    if not flags.architecture_supported_target:
        return "unsupported_target"
    if token_count < 4:
        return "too_vague"
    return "uncovered_concept"


def _flags(proposal: AIThreatProposal, model, comparisons: list[GroundTruthComparison], attribution: Attribution) -> DiagnosticFlags:
    known = entity_exists(model, proposal.target)
    surfaces = {item.id for item in model.attack_surfaces}
    evidence = evidence_ids(model)
    concept_reviewed = any(item.concept_match for item in comparisons)
    return DiagnosticFlags(
        target_is_known_entity=known,
        target_is_known_attack_surface=proposal.target in surfaces,
        evidence_refs_valid=all(ref in evidence for ref in proposal.evidence_refs)
        and not any(ref.startswith(_TROPIC_PREFIXES) for ref in proposal.evidence_refs),
        knowledge_refs_valid=attribution != "invalid_context_reference",
        framework_known=proposal.framework in ThreatFramework,
        concept_has_reviewed_reference=concept_reviewed,
        concept_is_not_reviewed=not concept_reviewed,
        architecture_supported_target=known,
    )


def _diagnose_proposal(
    scenario_id: str,
    arm: Literal["control", "tropic"],
    index: int,
    proposal: AIThreatProposal,
    context_ids: list[str],
    model,
) -> LiveProposalDiagnostic:
    judged = classify_proposal(scenario_id, proposal, proposal_id=_proposal_id(index, proposal))
    refs = items_for_scenario(scenario_id)
    comparisons = [_comparison(proposal, ref) for ref in refs]
    closest_id, overlap, dims = _closest(comparisons)
    attribution = _attribution(list(proposal.knowledge_refs), context_ids)
    flags = _flags(proposal, model, comparisons, attribution)
    tokens = tokenize(proposal.title) | tokenize(proposal.description)
    return LiveProposalDiagnostic(
        scenario_id=scenario_id,
        arm=arm,
        proposal_id=judged.proposal_id,
        title=proposal.title,
        framework=proposal.framework.value,
        target=proposal.target,
        attack_surface=proposal.attack_surface,
        knowledge_refs=list(proposal.knowledge_refs),
        evidence_refs=list(proposal.evidence_refs),
        gt_classification=judged.classification,
        matched_ground_truth_ids=[judged.matched_reference_id] if judged.matched_reference_id else [],
        closest_ground_truth_id=closest_id,
        closest_overlap_tokens=overlap,
        closest_matching_dimensions=dims,
        rejection_reasons=_proposal_reasons(comparisons, judged.classification),
        coverage_class=_coverage(judged.classification, flags, len(tokens)),
        attribution=attribution,
        comparisons=comparisons,
        diagnostic_flags=flags,
    )


def _arm_stats(arm: Literal["control", "tropic"], rows: list[LiveProposalDiagnostic]) -> ArmDiagnostic:
    return ArmDiagnostic(
        arm=arm,
        accepted_threats=len(rows),
        not_evaluable=sum(1 for item in rows if item.gt_classification == "not_evaluable"),
        matching_reviewed_concept=sum(1 for item in rows if item.matched_ground_truth_ids),
        knowledge_ref_proposals=sum(1 for item in rows if item.knowledge_refs),
        valid_knowledge_refs=sum(1 for item in rows if item.attribution == "valid_context_reference"),
        invalid_knowledge_refs=sum(1 for item in rows if item.attribution == "invalid_context_reference"),
        titles=[item.title for item in rows],
    )


def _aggregate(
    rows: list[LiveProposalDiagnostic],
    control: ArmDiagnostic | None = None,
    tropic: ArmDiagnostic | None = None,
) -> AggregateDiagnostic:
    def _any(pred) -> int:
        return sum(1 for item in rows if pred(item))

    tropic_only: list[str] = []
    common: list[str] = []
    if control is not None and tropic is not None:
        tropic_only = sorted(set(tropic.titles) - set(control.titles))
        shared = {tuple(sorted(tokenize(title))) for title in control.titles} & {
            tuple(sorted(tokenize(title))) for title in tropic.titles
        }
        common = [" ".join(item) for item in sorted(shared) if item]
    return AggregateDiagnostic(
        total_accepted_threats=len(rows),
        total_not_evaluable=_any(lambda item: item.gt_classification == "not_evaluable"),
        total_false_positive_candidates=_any(lambda item: item.gt_classification == "false_positive_candidate"),
        total_true_positive_candidates=_any(lambda item: item.gt_classification == "true_positive_candidate"),
        framework_matches=_any(lambda item: any(row.framework_match for row in item.comparisons)),
        target_matches=_any(lambda item: any(row.target_match for row in item.comparisons)),
        surface_matches=_any(lambda item: any(row.attack_surface_match for row in item.comparisons)),
        concept_matches=_any(lambda item: any(row.concept_match for row in item.comparisons)),
        target_mismatch_count=_any(lambda item: "target_mismatch" in item.rejection_reasons),
        framework_mismatch_count=_any(lambda item: "framework_mismatch" in item.rejection_reasons),
        concept_mismatch_count=_any(lambda item: "concept_mismatch" in item.rejection_reasons),
        multiple_mismatch_count=_any(lambda item: "multiple_dimension_mismatch" in item.rejection_reasons),
        ground_truth_coverage_gap_count=_any(lambda item: "ground_truth_not_covering_concept" in item.rejection_reasons),
        valid_knowledge_refs=_any(lambda item: item.attribution == "valid_context_reference"),
        invalid_knowledge_refs=_any(lambda item: item.attribution == "invalid_context_reference"),
        architecture_supported_targets=_any(lambda item: item.diagnostic_flags.architecture_supported_target),
        tropic_only_titles=tropic_only,
        common_normalized_concepts=common,
    )


def _load_proposal(summary: dict[str, Any]) -> AIThreatProposal:
    payload = summary.get("sanitized") or summary
    return AIThreatProposal.model_validate(payload)


def evaluate_live_llm_diagnostics(path: Path | None = None) -> LiveLlmDiagnostics:
    source = path or artifact_path()
    payload = json.loads(source.read_text())
    scenarios: list[ScenarioDiagnostic] = []
    all_rows: list[LiveProposalDiagnostic] = []
    for item in payload.get("scenarios") or []:
        scenario_id = item["scenario_id"]
        model = architecture_model(scenario_id)
        scenario_rows: list[LiveProposalDiagnostic] = []
        arms: dict[str, ArmDiagnostic] = {}
        for arm_name in ("control", "tropic"):
            arm = item[arm_name]
            context_ids = list((arm.get("tropic_context") or {}).get("context_record_ids") or [])
            rows: list[LiveProposalDiagnostic] = []
            for index, summary in enumerate(arm.get("proposal_summaries") or []):
                proposal = _load_proposal(summary)
                rows.append(_diagnose_proposal(scenario_id, arm_name, index, proposal, context_ids, model))
            arms[arm_name] = _arm_stats(arm_name, rows)  # type: ignore[arg-type]
            scenario_rows.extend(rows)
        scenarios.append(
            ScenarioDiagnostic(
                scenario_id=scenario_id,
                control=arms["control"],
                tropic=arms["tropic"],
                proposals=scenario_rows,
                aggregate=_aggregate(scenario_rows, arms["control"], arms["tropic"]),
            )
        )
        all_rows.extend(scenario_rows)
    control_all = _arm_stats("control", [item for item in all_rows if item.arm == "control"])
    tropic_all = _arm_stats("tropic", [item for item in all_rows if item.arm == "tropic"])
    return LiveLlmDiagnostics(
        source_artifact=str(ARTIFACT_RELATIVE),
        scenarios=scenarios,
        aggregate=_aggregate(all_rows, control_all, tropic_all),
        declared_winner=False,
        notes=[
            "Offline diagnostics of stored Task 1.70 proposals. Not a live LLM run.",
            "not_evaluable is not an automatic false positive.",
            "Valid TROPIC knowledge_refs are attribution, not correctness.",
            "This report does not rank CONTROL vs TROPIC.",
        ],
    )


def format_live_llm_diagnostics_summary(report: LiveLlmDiagnostics) -> str:
    agg = report.aggregate
    control = _arm_stats("control", [item for sc in report.scenarios for item in sc.proposals if item.arm == "control"])
    tropic = _arm_stats("tropic", [item for sc in report.scenarios for item in sc.proposals if item.arm == "tropic"])
    lines = [
        "# Live LLM proposal diagnostics",
        "",
        "Offline analysis of stored Task 1.70 accepted threat proposals against the reviewed ground-truth slice.",
        "This is not a quality winner and not proof that Gemini or TROPIC is better.",
        "",
        f"schema={report.schema_version} source={report.source_artifact} winner={report.declared_winner}",
        f"accepted_threats={agg.total_accepted_threats} not_evaluable={agg.total_not_evaluable} "
        f"TP={agg.total_true_positive_candidates} FP={agg.total_false_positive_candidates}",
        "",
        "## Why proposals did not match",
        "",
        f"- Target alignment against any reviewed item: {agg.target_matches}/{agg.total_accepted_threats} "
        f"(target_mismatch on {agg.target_mismatch_count})",
        f"- Concept alignment against any reviewed item: {agg.concept_matches}/{agg.total_accepted_threats} "
        f"(concept_mismatch on {agg.concept_mismatch_count})",
        f"- Framework alignment against any reviewed item: {agg.framework_matches}/{agg.total_accepted_threats} "
        f"(framework_mismatch on {agg.framework_mismatch_count})",
        f"- Attack-surface alignment against any reviewed item: {agg.surface_matches}/{agg.total_accepted_threats}",
        f"- Multiple matcher dimensions failed: {agg.multiple_mismatch_count}",
        f"- No meaningful token overlap with the reviewed slice: {agg.ground_truth_coverage_gap_count}",
        f"- Architecture-supported targets: {agg.architecture_supported_targets}/{agg.total_accepted_threats}",
        f"- Reviewed false-positive candidates: {agg.total_false_positive_candidates}",
        "",
        "Uncovered, vague, or unsupported-target proposals remain not_evaluable, not manufactured false positives.",
        "",
        "## CONTROL vs TROPIC (descriptive)",
        "",
        f"- CONTROL accepted={control.accepted_threats} not_evaluable={control.not_evaluable} "
        f"reviewed_matches={control.matching_reviewed_concept} knowledge_refs={control.knowledge_ref_proposals}",
        f"- TROPIC accepted={tropic.accepted_threats} not_evaluable={tropic.not_evaluable} "
        f"reviewed_matches={tropic.matching_reviewed_concept} knowledge_refs={tropic.knowledge_ref_proposals} "
        f"valid_attr={tropic.valid_knowledge_refs} invalid_attr={tropic.invalid_knowledge_refs}",
        f"- TROPIC-only titles={len(agg.tropic_only_titles)} common_normalized_concepts={len(agg.common_normalized_concepts)}",
        "",
        "## Per scenario",
        "",
    ]
    for item in report.scenarios:
        lines.append(f"### {item.scenario_id}")
        lines.append(
            f"CONTROL {item.control.accepted_threats} accepted / TROPIC {item.tropic.accepted_threats} accepted"
        )
        for proposal in item.proposals:
            closest = proposal.closest_ground_truth_id or "none"
            lines.append(
                f"- [{proposal.arm}] {proposal.title} target={proposal.target} framework={proposal.framework} "
                f"class={proposal.gt_classification} coverage={proposal.coverage_class} "
                f"reasons={','.join(proposal.rejection_reasons) or 'none'} closest={closest} "
                f"attr={proposal.attribution}"
            )
        lines.append("")
    lines.extend(["## Notes", ""])
    lines.extend(f"- {note}" for note in report.notes)
    return "\n".join(lines) + "\n"


def write_artifacts(report: LiveLlmDiagnostics, directory: Path | None = None) -> tuple[Path, Path]:
    directory = directory or (Path(__file__).resolve().parents[3] / "experiments" / "results")
    directory.mkdir(parents=True, exist_ok=True)
    json_path = directory / "live_llm_diagnostics_20260918T233032Z.json"
    md_path = directory / "live_llm_diagnostics_20260918T233032Z_summary.md"
    json_path.write_text(json.dumps(sanitize(report.model_dump(mode="json")), indent=2))
    md_path.write_text(format_live_llm_diagnostics_summary(report))
    return json_path, md_path


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    source = Path(args[0]) if args else None
    report = evaluate_live_llm_diagnostics(source)
    json_path, md_path = write_artifacts(report)
    print(f"status=ok proposals={report.aggregate.total_accepted_threats} winner={report.declared_winner}")
    print(f"wrote {json_path} {md_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
