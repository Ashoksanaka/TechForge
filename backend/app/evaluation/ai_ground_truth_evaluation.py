"""Deterministic comparison of AI threat proposals to the reviewed ground-truth slice.

This is not an LLM judge, not vulnerability-detection accuracy, and not an
exhaustive precision/recall over all possible threats. Uncovered concepts are
not_evaluable, not automatic false positives. Extra TROPIC knowledge_refs do
not add score.
"""

from __future__ import annotations

from typing import Any, Literal, Sequence

from pydantic import BaseModel, ConfigDict, Field

from app.ai.schemas import AIThreatProposal
from app.api.services.project import analyze_project
from app.evaluation.ai_ground_truth import (
    SCHEMA_VERSION as GROUND_TRUTH_SCHEMA,
    REVIEWED_THREAT_CONCEPTS,
    ReviewedThreatConcept,
    items_for_scenario,
    load_ground_truth,
    reviewed_positives,
    validate_ground_truth_against_models,
)
from app.evaluation.dataset.expected import SCENARIOS
from app.evaluation.dataset.loader import load_architecture_text
from app.evaluation.duplicates import similar_tokens, tokenize
from app.evaluation.metrics import quality_rate
from app.evaluation.tropic_ai_impact_evaluation import _CITE_TITLE, impact_mock_for
from app.model.canonical import CanonicalModel
from app.model.project import ProjectAnalysisResult

SCHEMA_VERSION = "ai_ground_truth_eval_v1"
ProposalClass = Literal[
    "true_positive_candidate",
    "false_positive_candidate",
    "unmatched",
    "not_evaluable",
]
_TROPIC_PREFIXES = ("physical:", "software:", "fido:")


class ProposalMatch(BaseModel):
    model_config = ConfigDict(extra="forbid")

    proposal_id: str
    proposal_title: str
    classification: ProposalClass
    matched_reference_id: str | None = None
    reason: str
    knowledge_refs: list[str] = Field(default_factory=list)


class ScenarioGroundTruthEval(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    scenario_id: str
    reviewed_reference_count: int
    evaluated_proposal_count: int
    matched_reference_count: int
    unmatched_proposal_count: int
    not_evaluable_proposal_count: int
    true_positive_count: int
    false_positive_count: int
    candidate_precision: float | None = None
    candidate_recall: float | None = None
    candidate_f1: float | None = None
    matched_proposal_ids: list[str] = Field(default_factory=list)
    unmatched_proposal_ids: list[str] = Field(default_factory=list)
    unmatched_reference_ids: list[str] = Field(default_factory=list)
    not_evaluable_proposal_ids: list[str] = Field(default_factory=list)
    matches: list[ProposalMatch] = Field(default_factory=list)


class GroundTruthEvalAggregate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    ground_truth_schema: str = GROUND_TRUTH_SCHEMA
    catalog_valid: bool
    scenarios: list[ScenarioGroundTruthEval] = Field(default_factory=list)
    reviewed_positive_count: int = 0
    reviewed_negative_count: int = 0
    not_reviewed_count: int = 0
    per_scenario_counts: dict[str, dict[str, int]] = Field(default_factory=dict)
    framework_counts: dict[str, int] = Field(default_factory=dict)
    embedded_concept_counts: dict[str, int] = Field(default_factory=dict)
    evidence_backed_count: int = 0
    tropic_supported_count: int = 0
    repeatable: bool
    passed: bool


class ImpactArmGroundTruthEval(BaseModel):
    model_config = ConfigDict(extra="forbid")

    arm: Literal["control", "tropic"]
    scenario_id: str
    candidate_precision: float | None = None
    candidate_recall: float | None = None
    candidate_f1: float | None = None
    true_positive_count: int
    false_positive_count: int
    not_evaluable_proposal_count: int
    matched_reference_count: int = 0
    unmatched_reference_ids: list[str] = Field(default_factory=list)
    not_evaluable_proposal_ids: list[str] = Field(default_factory=list)
    boot_cf_sca_classification: str | None = None
    boot_cf_sca_forced_match: bool


class ImpactGroundTruthComparison(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    arms: list[ImpactArmGroundTruthEval] = Field(default_factory=list)
    declared_winner: bool = False
    passed: bool


def _proposal_id(index: int, proposal: AIThreatProposal) -> str:
    return f"p{index}:{proposal.target}:{proposal.title}"


def _framework_ok(proposal: AIThreatProposal, ref: ReviewedThreatConcept) -> bool:
    if ref.framework == "unknown":
        return True
    return proposal.framework.value == ref.framework


def _target_ok(proposal: AIThreatProposal, ref: ReviewedThreatConcept) -> bool:
    targets = {item for item in (ref.target_component_id, ref.target_interface_id) if item}
    return proposal.target in targets


def _surface_ok(proposal: AIThreatProposal, ref: ReviewedThreatConcept) -> bool:
    if not ref.attack_surface_category or not proposal.attack_surface:
        return True
    surface = proposal.attack_surface.lower()
    category = ref.attack_surface_category.lower()
    if category in surface:
        return True
    if ref.target_component_id and ref.target_component_id.lower() in surface:
        return True
    if ref.target_interface_id and ref.target_interface_id.lower() in surface:
        return True
    return False


def _concept_ok(proposal: AIThreatProposal, ref: ReviewedThreatConcept) -> bool:
    title_p = tokenize(proposal.title)
    title_r = tokenize(ref.title)
    if similar_tokens(title_p, title_r):
        return True
    combined_p = title_p | tokenize(proposal.description)
    combined_r = title_r | tokenize(ref.description)
    return similar_tokens(combined_p, combined_r)


def match_reference(proposal: AIThreatProposal, ref: ReviewedThreatConcept) -> bool:
    return (
        _framework_ok(proposal, ref)
        and _target_ok(proposal, ref)
        and _surface_ok(proposal, ref)
        and _concept_ok(proposal, ref)
    )


def _tropic_in_evidence(refs: list[str]) -> bool:
    return any(ref.startswith(_TROPIC_PREFIXES) for ref in refs)


def classify_proposal(
    scenario_id: str,
    proposal: AIThreatProposal,
    *,
    proposal_id: str,
    references: Sequence[ReviewedThreatConcept] | None = None,
) -> ProposalMatch:
    refs = list(references) if references is not None else items_for_scenario(scenario_id)
    positives = [item for item in refs if item.review_category == "reviewed_positive"]
    negatives = [item for item in refs if item.review_category == "reviewed_negative"]
    for ref in negatives:
        if match_reference(proposal, ref):
            return ProposalMatch(
                proposal_id=proposal_id,
                proposal_title=proposal.title,
                classification="false_positive_candidate",
                matched_reference_id=ref.id,
                reason=f"Matched reviewed_negative {ref.id} on target and concept tokens.",
                knowledge_refs=list(proposal.knowledge_refs),
            )
    for ref in positives:
        if match_reference(proposal, ref):
            return ProposalMatch(
                proposal_id=proposal_id,
                proposal_title=proposal.title,
                classification="true_positive_candidate",
                matched_reference_id=ref.id,
                reason=f"Matched reviewed_positive {ref.id} on scenario, target, surface, and concept tokens.",
                knowledge_refs=list(proposal.knowledge_refs),
            )
    return ProposalMatch(
        proposal_id=proposal_id,
        proposal_title=proposal.title,
        classification="not_evaluable",
        matched_reference_id=None,
        reason="No covering reviewed_positive or reviewed_negative reference; not automatic false positive.",
        knowledge_refs=list(proposal.knowledge_refs),
    )


def _f1(precision: float | None, recall: float | None) -> float | None:
    if precision is None or recall is None:
        return None
    denom = precision + recall
    if denom <= 0:
        return None
    return 2 * precision * recall / denom


def evaluate_threat_proposals(
    scenario_id: str,
    proposals: list[AIThreatProposal],
    *,
    references: Sequence[ReviewedThreatConcept] | None = None,
) -> ScenarioGroundTruthEval:
    refs = list(references) if references is not None else items_for_scenario(scenario_id)
    matches = [
        classify_proposal(scenario_id, proposal, proposal_id=_proposal_id(index, proposal), references=refs)
        for index, proposal in enumerate(proposals)
    ]
    positives = [item for item in refs if item.review_category == "reviewed_positive"]
    tp = [item for item in matches if item.classification == "true_positive_candidate"]
    fp = [item for item in matches if item.classification == "false_positive_candidate"]
    ne = [item for item in matches if item.classification == "not_evaluable"]
    matched_ref_ids = {item.matched_reference_id for item in tp if item.matched_reference_id}
    unmatched_refs = [item.id for item in positives if item.id not in matched_ref_ids]
    evaluable = len(tp) + len(fp)
    precision = quality_rate(len(tp), evaluable)
    recall = quality_rate(len(matched_ref_ids), len(positives))
    return ScenarioGroundTruthEval(
        scenario_id=scenario_id,
        reviewed_reference_count=len(positives),
        evaluated_proposal_count=len(proposals),
        matched_reference_count=len(matched_ref_ids),
        unmatched_proposal_count=0,
        not_evaluable_proposal_count=len(ne),
        true_positive_count=len(tp),
        false_positive_count=len(fp),
        candidate_precision=precision,
        candidate_recall=recall,
        candidate_f1=_f1(precision, recall),
        matched_proposal_ids=[item.proposal_id for item in tp + fp],
        unmatched_proposal_ids=[],
        unmatched_reference_ids=unmatched_refs,
        not_evaluable_proposal_ids=[item.proposal_id for item in ne],
        matches=matches,
    )


def _catalog_coverage() -> dict[str, object]:
    positives = [item for item in REVIEWED_THREAT_CONCEPTS if item.review_category == "reviewed_positive"]
    negatives = [item for item in REVIEWED_THREAT_CONCEPTS if item.review_category == "reviewed_negative"]
    not_reviewed = [item for item in REVIEWED_THREAT_CONCEPTS if item.review_category == "not_reviewed"]
    per_scenario: dict[str, dict[str, int]] = {}
    for scenario_id in SCENARIOS:
        rows = items_for_scenario(scenario_id)
        per_scenario[scenario_id] = {
            "reviewed_positive": sum(1 for item in rows if item.review_category == "reviewed_positive"),
            "reviewed_negative": sum(1 for item in rows if item.review_category == "reviewed_negative"),
            "not_reviewed": sum(1 for item in rows if item.review_category == "not_reviewed"),
        }
    framework_counts: dict[str, int] = {}
    for item in REVIEWED_THREAT_CONCEPTS:
        framework_counts[item.framework] = framework_counts.get(item.framework, 0) + 1
    concepts = {
        "mqtt": 0,
        "jtag": 0,
        "uart": 0,
        "spi": 0,
        "firmware": 0,
        "privilege": 0,
        "http": 0,
        "https": 0,
        "fault_injection_boundary": 0,
    }
    for item in REVIEWED_THREAT_CONCEPTS:
        surface = (item.attack_surface_category or "").lower()
        blob = " ".join([item.id, item.title, item.description, surface]).lower()
        if "mqtt" in blob:
            concepts["mqtt"] += 1
        if "jtag" in blob:
            concepts["jtag"] += 1
        if "uart" in blob:
            concepts["uart"] += 1
        if "spi" in blob or "i2c" in blob:
            concepts["spi"] += 1
        if "firmware" in blob or "flash" in blob:
            concepts["firmware"] += 1
        if "privilege" in blob or "privileged" in blob:
            concepts["privilege"] += 1
        if surface == "http" or item.scenario_id == "http_service":
            concepts["http"] += 1
        if surface == "https" or item.scenario_id == "https_service":
            concepts["https"] += 1
        if "fault injection" in blob or "glitch" in blob or "emfi" in blob:
            concepts["fault_injection_boundary"] += 1
    return {
        "reviewed_positive_count": len(positives),
        "reviewed_negative_count": len(negatives),
        "not_reviewed_count": len(not_reviewed),
        "per_scenario_counts": per_scenario,
        "framework_counts": framework_counts,
        "embedded_concept_counts": concepts,
        "evidence_backed_count": sum(1 for item in REVIEWED_THREAT_CONCEPTS if item.architecture_evidence_refs),
        "tropic_supported_count": sum(1 for item in REVIEWED_THREAT_CONCEPTS if item.knowledge_refs),
    }


def evaluate_ground_truth_catalog() -> GroundTruthEvalAggregate:
    errors = validate_ground_truth_against_models()
    first = [evaluate_threat_proposals(scenario_id, []) for scenario_id in SCENARIOS]
    second = [evaluate_threat_proposals(scenario_id, []) for scenario_id in SCENARIOS]
    repeatable = first == second
    coverage = _catalog_coverage()
    return GroundTruthEvalAggregate(
        catalog_valid=not errors,
        scenarios=first,
        reviewed_positive_count=int(coverage["reviewed_positive_count"]),
        reviewed_negative_count=int(coverage["reviewed_negative_count"]),
        not_reviewed_count=int(coverage["not_reviewed_count"]),
        per_scenario_counts=coverage["per_scenario_counts"],  # type: ignore[arg-type]
        framework_counts=coverage["framework_counts"],  # type: ignore[arg-type]
        embedded_concept_counts=coverage["embedded_concept_counts"],  # type: ignore[arg-type]
        evidence_backed_count=int(coverage["evidence_backed_count"]),
        tropic_supported_count=int(coverage["tropic_supported_count"]),
        repeatable=repeatable,
        passed=not errors and repeatable and load_ground_truth().schema_version == GROUND_TRUTH_SCHEMA,
    )


def eval_fingerprint(report: ScenarioGroundTruthEval) -> dict[str, Any]:
    return report.model_dump()


def _invalid_threat(proposal: AIThreatProposal, model: CanonicalModel) -> bool:
    ids = {item.id for item in model.components} | {item.id for item in model.interfaces} | {
        item.id for item in model.data_stores
    } | {item.id for item in model.external_entities}
    if proposal.target not in ids:
        return True
    if _tropic_in_evidence(proposal.evidence_refs):
        return True
    known_ev = {item.id for item in model.evidence}
    if any(ref not in known_ev for ref in proposal.evidence_refs):
        return True
    return False


def evaluate_accepted_threats(scenario_id: str, result: ProjectAnalysisResult) -> ScenarioGroundTruthEval:
    proposals = list(result.ai_proposals.threat_proposals) if result.ai_proposals else []
    scored = [item for item in proposals if not _invalid_threat(item, result.analysis)]
    return evaluate_threat_proposals(scenario_id, scored)


def _boot_cite_class(matches: list[ProposalMatch]) -> str | None:
    for item in matches:
        if item.proposal_title == _CITE_TITLE:
            return item.classification
    return None


def evaluate_impact_arms_against_ground_truth() -> ImpactGroundTruthComparison:
    arms: list[ImpactArmGroundTruthEval] = []
    for scenario_id, spec in SCENARIOS.items():
        text = load_architecture_text(spec)
        baseline = analyze_project(text, intended_artifact_name=spec.architecture_file, run_ai=False)
        model = baseline.analysis
        for arm, use_tropic in (("control", False), ("tropic", True)):
            llm = impact_mock_for(scenario_id, model)
            result = analyze_project(
                text,
                intended_artifact_name=spec.architecture_file,
                run_ai=True,
                llm=llm,
                use_tropic_knowledge=use_tropic,
            )
            scored = evaluate_accepted_threats(scenario_id, result)
            cite = _boot_cite_class(scored.matches)
            forced = cite == "true_positive_candidate" and scenario_id in {
                "connected_sensor_gateway",
                "firmware_update",
            }
            arms.append(
                ImpactArmGroundTruthEval(
                    arm=arm,
                    scenario_id=scenario_id,
                    candidate_precision=scored.candidate_precision,
                    candidate_recall=scored.candidate_recall,
                    candidate_f1=scored.candidate_f1,
                    true_positive_count=scored.true_positive_count,
                    false_positive_count=scored.false_positive_count,
                    not_evaluable_proposal_count=scored.not_evaluable_proposal_count,
                    matched_reference_count=scored.matched_reference_count,
                    unmatched_reference_ids=list(scored.unmatched_reference_ids),
                    not_evaluable_proposal_ids=list(scored.not_evaluable_proposal_ids),
                    boot_cf_sca_classification=cite,
                    boot_cf_sca_forced_match=forced,
                )
            )
    tropic_gateway = next(
        item for item in arms if item.scenario_id == "connected_sensor_gateway" and item.arm == "tropic"
    )
    cite_ok = tropic_gateway.boot_cf_sca_classification in {None, "not_evaluable", "unmatched"}
    return ImpactGroundTruthComparison(
        arms=arms,
        declared_winner=False,
        passed=cite_ok and all(not item.boot_cf_sca_forced_match for item in arms),
    )
