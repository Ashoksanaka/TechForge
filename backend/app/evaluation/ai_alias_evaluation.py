"""Reviewed-alias coverage evaluator. Separate from the strict matcher.

Alias matches are reviewed-concept coverage, not confirmed true positives and
not a TROPIC quality score.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from app.ai.schemas import AIThreatProposal
from app.evaluation.ai_concept_aliases import CONCEPT_ALIASES, ConceptAlias, alias_concept_matches
from app.evaluation.ai_ground_truth import REVIEWED_THREAT_CONCEPTS, items_for_scenario
from app.evaluation.ai_ground_truth_evaluation import (
    _concept_ok,
    _framework_ok,
    _proposal_id,
    _surface_ok,
    _target_ok,
    classify_proposal,
    evaluate_threat_proposals,
)
from app.evaluation.kimi_run import sanitize

SCHEMA_VERSION = "ai_alias_eval_v1"
ARTIFACT_RELATIVE = Path("experiments/results/live_llm_pilot_20260918T233032Z.json")
_TROPIC_PREFIXES = ("physical:", "software:", "fido:")
AliasClass = Literal[
    "strict_match",
    "alias_match",
    "framework_mismatch",
    "target_mismatch",
    "surface_mismatch",
    "uncovered_concept",
    "not_evaluable",
]


class AliasProposalEval(BaseModel):
    model_config = ConfigDict(extra="forbid")

    proposal_id: str
    scenario_id: str
    arm: str | None = None
    title: str
    framework: str
    target: str
    attack_surface: str | None = None
    knowledge_refs: list[str] = Field(default_factory=list)
    evidence_refs: list[str] = Field(default_factory=list)
    tropic_ids_in_evidence: bool = False
    strict_classification: str
    alias_classification: AliasClass
    reviewed_concept_match: bool
    matched_ground_truth_id: str | None = None
    alias_id: str | None = None
    canonical_concept: str | None = None
    target_match: bool
    surface_match: bool
    framework_match: bool
    strict_concept_match: bool
    reviewed_alias_match: bool
    rejection_reasons: list[str] = Field(default_factory=list)


class AliasArmCounts(BaseModel):
    model_config = ConfigDict(extra="forbid")

    arm: str
    strict_match_count: int = 0
    reviewed_concept_match_count: int = 0
    newly_resolved_count: int = 0
    still_uncovered_count: int = 0
    framework_mismatch_count: int = 0
    target_mismatch_count: int = 0
    surface_mismatch_count: int = 0
    knowledge_associated: int = 0
    alias_matches_with_knowledge_refs: int = 0
    alias_matches_without_knowledge_refs: int = 0


class AliasEvalCounts(BaseModel):
    model_config = ConfigDict(extra="forbid")

    strict_match_count: int = 0
    reviewed_concept_match_count: int = 0
    newly_resolved_count: int = 0
    still_uncovered_count: int = 0
    framework_mismatch_count: int = 0
    target_mismatch_count: int = 0
    surface_mismatch_count: int = 0


class ScenarioAliasEval(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scenario_id: str
    proposals: list[AliasProposalEval] = Field(default_factory=list)
    counts: AliasEvalCounts


class AliasEvaluationReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    source_artifact: str | None = None
    scenarios: list[ScenarioAliasEval] = Field(default_factory=list)
    counts: AliasEvalCounts
    control: AliasArmCounts | None = None
    tropic: AliasArmCounts | None = None
    declared_winner: bool = False
    notes: list[str] = Field(default_factory=list)


def _gt(gt_id: str):
    return next(item for item in REVIEWED_THREAT_CONCEPTS if item.id == gt_id)


def _pick_alias(proposal: AIThreatProposal, scenario_id: str) -> tuple[ConceptAlias | None, list[str]]:
    reasons: list[str] = []
    best: tuple[int, ConceptAlias] | None = None
    refs = {item.id: item for item in items_for_scenario(scenario_id)}
    for entry in CONCEPT_ALIASES:
        ref = refs.get(entry.canonical_ground_truth_id)
        if ref is None:
            continue
        concept = alias_concept_matches(proposal, entry)
        target = _target_ok(proposal, ref)
        surface = _surface_ok(proposal, ref)
        framework = _framework_ok(proposal, ref)
        if not concept:
            continue
        if not target:
            reasons.append("no_alias_match:target_mismatch")
            continue
        if not surface:
            reasons.append("no_alias_match:surface_mismatch")
            continue
        rank = int(framework) * 2 + 1
        if best is None or rank > best[0]:
            best = (rank, entry)
    return (best[1] if best else None), reasons


def _classify_alias(
    proposal: AIThreatProposal,
    scenario_id: str,
    strict_class: str,
) -> AliasProposalEval:
    judged = classify_proposal(scenario_id, proposal, proposal_id=_proposal_id(0, proposal))
    entry, miss_reasons = _pick_alias(proposal, scenario_id)
    strict_concept = False
    target_ok = surface_ok = framework_ok = False
    alias_id = None
    gt_id = None
    canonical = None
    reviewed_alias = False
    reasons: list[str] = list(miss_reasons)
    alias_class: AliasClass
    if entry is not None:
        ref = _gt(entry.canonical_ground_truth_id)
        target_ok = _target_ok(proposal, ref)
        surface_ok = _surface_ok(proposal, ref)
        framework_ok = _framework_ok(proposal, ref)
        reviewed_alias = alias_concept_matches(proposal, entry)
        alias_id = entry.alias_id
        gt_id = entry.canonical_ground_truth_id
        canonical = entry.canonical_concept
        strict_concept = _concept_ok(proposal, ref)
        if strict_class == "true_positive_candidate":
            alias_class = "strict_match"
            gt_id = judged.matched_reference_id or gt_id
        elif reviewed_alias and target_ok and surface_ok and not framework_ok:
            alias_class = "framework_mismatch"
            reasons.append("alias_match_framework_mismatch")
        elif reviewed_alias and target_ok and surface_ok and framework_ok:
            alias_class = "alias_match"
        elif not target_ok:
            alias_class = "target_mismatch"
            reasons.append("target_mismatch")
        elif not surface_ok:
            alias_class = "surface_mismatch"
            reasons.append("surface_mismatch")
        else:
            alias_class = "uncovered_concept"
            reasons.append("not_evaluable")
    else:
        if strict_class == "true_positive_candidate":
            alias_class = "strict_match"
            gt_id = judged.matched_reference_id
        elif strict_class == "false_positive_candidate":
            alias_class = "not_evaluable"
            reasons.append("reviewed_negative_is_not_alias_coverage")
            gt_id = judged.matched_reference_id
        else:
            alias_class = "uncovered_concept"
            reasons.append("uncovered_concept")
            reasons.append("not_evaluable")
        positives = [item for item in items_for_scenario(scenario_id) if item.review_category == "reviewed_positive"]
        target_ok = any(_target_ok(proposal, item) for item in positives)
        surface_ok = any(_surface_ok(proposal, item) for item in positives)
        framework_ok = any(_framework_ok(proposal, item) for item in positives)
    reviewed_concept = alias_class in {"strict_match", "alias_match"}
    tropic_ev = any(ref.startswith(_TROPIC_PREFIXES) for ref in proposal.evidence_refs)
    return AliasProposalEval(
        proposal_id=judged.proposal_id,
        scenario_id=scenario_id,
        title=proposal.title,
        framework=proposal.framework.value,
        target=proposal.target,
        attack_surface=proposal.attack_surface,
        knowledge_refs=list(proposal.knowledge_refs),
        evidence_refs=list(proposal.evidence_refs),
        tropic_ids_in_evidence=tropic_ev,
        strict_classification=strict_class,
        alias_classification=alias_class,
        reviewed_concept_match=reviewed_concept,
        matched_ground_truth_id=gt_id,
        alias_id=alias_id,
        canonical_concept=canonical,
        target_match=target_ok,
        surface_match=surface_ok,
        framework_match=framework_ok,
        strict_concept_match=strict_concept,
        reviewed_alias_match=reviewed_alias,
        rejection_reasons=list(dict.fromkeys(reasons)),
    )


def evaluate_threat_proposals_with_reviewed_aliases(
    scenario_id: str,
    proposals: list[AIThreatProposal],
    *,
    arm: str | None = None,
) -> ScenarioAliasEval:
    strict = evaluate_threat_proposals(scenario_id, proposals)
    rows: list[AliasProposalEval] = []
    for index, proposal in enumerate(proposals):
        row = _classify_alias(proposal, scenario_id, strict.matches[index].classification)
        row = row.model_copy(update={"proposal_id": strict.matches[index].proposal_id, "arm": arm})
        rows.append(row)
    return ScenarioAliasEval(scenario_id=scenario_id, proposals=rows, counts=_counts(rows))


def _counts(rows: list[AliasProposalEval]) -> AliasEvalCounts:
    def _n(kind: str) -> int:
        return sum(1 for item in rows if item.alias_classification == kind)

    return AliasEvalCounts(
        strict_match_count=_n("strict_match"),
        reviewed_concept_match_count=sum(1 for item in rows if item.reviewed_concept_match),
        newly_resolved_count=sum(
            1 for item in rows if item.alias_classification == "alias_match" and item.strict_classification != "true_positive_candidate"
        ),
        still_uncovered_count=_n("uncovered_concept") + _n("not_evaluable"),
        framework_mismatch_count=_n("framework_mismatch"),
        target_mismatch_count=_n("target_mismatch"),
        surface_mismatch_count=_n("surface_mismatch"),
    )


def _arm_counts(arm: str, rows: list[AliasProposalEval]) -> AliasArmCounts:
    base = _counts(rows)
    alias_hits = [item for item in rows if item.reviewed_concept_match]
    return AliasArmCounts(
        arm=arm,
        strict_match_count=base.strict_match_count,
        reviewed_concept_match_count=base.reviewed_concept_match_count,
        newly_resolved_count=base.newly_resolved_count,
        still_uncovered_count=base.still_uncovered_count,
        framework_mismatch_count=base.framework_mismatch_count,
        target_mismatch_count=base.target_mismatch_count,
        surface_mismatch_count=base.surface_mismatch_count,
        knowledge_associated=sum(1 for item in rows if item.knowledge_refs),
        alias_matches_with_knowledge_refs=sum(1 for item in alias_hits if item.knowledge_refs),
        alias_matches_without_knowledge_refs=sum(1 for item in alias_hits if not item.knowledge_refs),
    )


def _load_proposal(summary: dict[str, Any]) -> AIThreatProposal:
    return AIThreatProposal.model_validate(summary.get("sanitized") or summary)


def evaluate_live_alias_diagnostics(path: Path | None = None) -> AliasEvaluationReport:
    source = path
    if source is None:
        here = Path(__file__).resolve()
        for candidate in (here.parents[3] / ARTIFACT_RELATIVE, Path.cwd() / ARTIFACT_RELATIVE):
            if candidate.is_file():
                source = candidate
                break
        if source is None:
            raise FileNotFoundError("historical Task 1.70 live LLM artifact not available in this test environment")
    payload = json.loads(source.read_text())
    scenarios: list[ScenarioAliasEval] = []
    all_rows: list[AliasProposalEval] = []
    for item in payload.get("scenarios") or []:
        scenario_id = item["scenario_id"]
        merged: list[AliasProposalEval] = []
        for arm_name in ("control", "tropic"):
            proposals = [_load_proposal(summary) for summary in item[arm_name].get("proposal_summaries") or []]
            evaluated = evaluate_threat_proposals_with_reviewed_aliases(scenario_id, proposals, arm=arm_name)
            merged.extend(evaluated.proposals)
        scenarios.append(ScenarioAliasEval(scenario_id=scenario_id, proposals=merged, counts=_counts(merged)))
        all_rows.extend(merged)
    return AliasEvaluationReport(
        source_artifact=str(ARTIFACT_RELATIVE),
        scenarios=scenarios,
        counts=_counts(all_rows),
        control=_arm_counts("control", [item for item in all_rows if item.arm == "control"]),
        tropic=_arm_counts("tropic", [item for item in all_rows if item.arm == "tropic"]),
        declared_winner=False,
        notes=[
            "Reviewed-concept coverage under explicit aliases. Not confirmed vulnerabilities.",
            "Strict matcher results are unchanged. Alias matches are not a TROPIC quality score.",
        ],
    )


def format_alias_diagnostics_summary(report: AliasEvaluationReport) -> str:
    c = report.counts
    lines = [
        "# Reviewed-concept alias diagnostics",
        "",
        "Offline alias-layer coverage of stored Task 1.70 accepted threats. Not a winner and not confirmed detections.",
        "",
        f"schema={report.schema_version} source={report.source_artifact} winner={report.declared_winner}",
        f"strict_match={c.strict_match_count} reviewed_concept_match={c.reviewed_concept_match_count} "
        f"newly_resolved={c.newly_resolved_count} still_uncovered={c.still_uncovered_count}",
        f"framework_mismatch={c.framework_mismatch_count} target_mismatch={c.target_mismatch_count} "
        f"surface_mismatch={c.surface_mismatch_count}",
        "",
        "## Answers",
        "",
        f"1. Genuinely uncovered (still_uncovered): {c.still_uncovered_count} of the stored accepted threats.",
        f"2. Wording variants resolved by aliases (newly_resolved reviewed-concept coverage): {c.newly_resolved_count}.",
        "3. Aliases used are listed per proposal below.",
        f"4. Remaining alignment failures: framework={c.framework_mismatch_count} target={c.target_mismatch_count} surface={c.surface_mismatch_count}.",
        "5. TROPIC-arm reviewed-concept coverage is descriptive only; knowledge_refs are attribution, not evidence.",
        "6. Task 1.71 coverage gap that was terminology is newly_resolved; the rest remains uncovered concepts.",
        "",
        "## CONTROL vs TROPIC",
        "",
    ]
    for arm in (report.control, report.tropic):
        if arm is None:
            continue
        lines.append(
            f"- {arm.arm}: strict={arm.strict_match_count} reviewed_concept={arm.reviewed_concept_match_count} "
            f"newly_resolved={arm.newly_resolved_count} uncovered={arm.still_uncovered_count} "
            f"framework_mismatch={arm.framework_mismatch_count} knowledge_associated={arm.knowledge_associated} "
            f"alias_with_refs={arm.alias_matches_with_knowledge_refs} alias_without_refs={arm.alias_matches_without_knowledge_refs}"
        )
    lines.extend(["", "## Proposals", ""])
    for scenario in report.scenarios:
        lines.append(f"### {scenario.scenario_id}")
        for item in scenario.proposals:
            lines.append(
                f"- [{item.arm}] {item.title} strict={item.strict_classification} alias={item.alias_classification} "
                f"gt={item.matched_ground_truth_id or 'none'} alias_id={item.alias_id or 'none'} "
                f"fw/target/surface={item.framework_match}/{item.target_match}/{item.surface_match} "
                f"knowledge_refs={len(item.knowledge_refs)}"
            )
        lines.append("")
    lines.extend(["## Notes", ""])
    lines.extend(f"- {note}" for note in report.notes)
    return "\n".join(lines) + "\n"


def write_artifacts(report: AliasEvaluationReport, directory: Path | None = None) -> tuple[Path, Path]:
    directory = directory or (Path(__file__).resolve().parents[3] / "experiments" / "results")
    directory.mkdir(parents=True, exist_ok=True)
    json_path = directory / "ai_alias_diagnostics_20260918T233032Z.json"
    md_path = directory / "ai_alias_diagnostics_20260918T233032Z_summary.md"
    json_path.write_text(json.dumps(sanitize(report.model_dump(mode="json")), indent=2))
    md_path.write_text(format_alias_diagnostics_summary(report))
    return json_path, md_path


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    source = Path(args[0]) if args else None
    report = evaluate_live_alias_diagnostics(source)
    json_path, md_path = write_artifacts(report)
    print(f"status=ok newly_resolved={report.counts.newly_resolved_count} uncovered={report.counts.still_uncovered_count} winner={report.declared_winner}")
    print(f"wrote {json_path} {md_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
