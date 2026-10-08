"""Unified offline research benchmark across deterministic, drift, TROPIC, MockLLM, and GT.

Orchestration only. Observations are not an overall quality winner and not
proof that TROPIC improves real-world threat detection.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from app.api.services.project import analyze_project
from app.evaluation.ai_ground_truth_evaluation import evaluate_threat_proposals
from app.evaluation.dataset.expected import SCENARIOS
from app.evaluation.dataset.loader import load_architecture_text
from app.evaluation.drift_scenarios import get_drift_scenario, run_drift_scenario
from app.evaluation.end_to_end import _DRIFT_MAP
from app.evaluation.kimi_run import fingerprint
from app.evaluation.metrics import quality_rate
from app.evaluation.project_evaluation import (
    GATEWAY_EXPECTED_COUNTS,
    GATEWAY_REFERENCE_VERSION,
    GATEWAY_SCENARIO_ID,
    PipelineCounts,
    pipeline_counts,
)
from app.evaluation.tropic_ai_grounded_impact import impact_grounded_mock_for
from app.evaluation.tropic_ai_impact_evaluation import FORBIDDEN_CONTEXT_IDS, GATEWAY_AI_CONTEXT_RECORD_IDS
from app.evaluation.tropic_applicability_evaluation import evaluate_tropic_applicability_scenario
from app.evaluation.tropic_context_evaluation import evaluate_tropic_ai_context_scenario
from app.evaluation.tropic_retrieval_evaluation import evaluate_tropic_retrieval_scenario
from app.extraction.configuration import build_configuration_model
from app.extraction.mermaid import parse_mermaid
from app.extraction.semantic import build_canonical_model
from app.model.project import ProjectAIProposals, ProjectAnalysisResult
from app.security.drift import compare_drift

SCHEMA_VERSION = "unified_research_benchmark_v1"
_TROPIC_PREFIXES = ("physical:", "software:", "fido:")


class DeterministicLayer(BaseModel):
    model_config = ConfigDict(extra="forbid")

    counts: PipelineCounts
    canonical_fingerprint: dict[str, Any] = Field(default_factory=dict)
    gateway_baseline_match: bool | None = None


class DriftFindingRow(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    property_name: str
    expected: str
    observed: str
    architecture_evidence_id: str
    implementation_evidence_id: str
    status: str
    confidence: float


class DriftLayer(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["evaluated", "not_evaluated"]
    drift_scenario_id: str | None = None
    expected_finding_count: int | None = None
    actual_finding_count: int | None = None
    finding_ids: list[str] = Field(default_factory=list)
    findings: list[DriftFindingRow] = Field(default_factory=list)
    passed: bool | None = None


class TropicRetrievalLayer(BaseModel):
    model_config = ConfigDict(extra="forbid")

    candidate_count: int
    candidate_record_ids: list[str] = Field(default_factory=list)


class TropicApplicabilityLayer(BaseModel):
    model_config = ConfigDict(extra="forbid")

    direct_count: int
    conditional_count: int
    not_relevant_count: int
    unresolved_count: int
    applicable_record_ids: list[str] = Field(default_factory=list)


class AIContextLayer(BaseModel):
    model_config = ConfigDict(extra="forbid")

    applicable_count: int
    direct_count: int
    conditional_count: int
    context_record_ids: list[str] = Field(default_factory=list)
    leakage_count: int


class AttributionRow(BaseModel):
    model_config = ConfigDict(extra="forbid")

    proposal_title: str
    target: str
    classification: str
    knowledge_refs: list[str] = Field(default_factory=list)
    evidence_refs: list[str] = Field(default_factory=list)
    context_record_ids: list[str] = Field(default_factory=list)
    knowledge_in_context: bool


class AIArmLayer(BaseModel):
    model_config = ConfigDict(extra="forbid")

    output_status: str | None
    accepted_threats: int
    accepted_paths: int
    accepted_tests: int
    rejected_count: int
    rejection_codes: list[str] = Field(default_factory=list)
    accepted_titles: list[str] = Field(default_factory=list)
    true_positive_count: int
    false_positive_count: int
    not_evaluable_count: int
    reviewed_reference_count: int
    unmatched_reference_ids: list[str] = Field(default_factory=list)
    matched_reference_ids: list[str] = Field(default_factory=list)
    candidate_precision: float | None = None
    candidate_recall: float | None = None
    candidate_f1: float | None = None
    attributions: list[AttributionRow] = Field(default_factory=list)


class ComparisonRow(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scenario_id: str
    control_tp_fp_ne: str
    tropic_tp_fp_ne: str
    context_count: int
    notes: str


class ScenarioUnifiedResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scenario_id: str
    deterministic: DeterministicLayer
    drift: DriftLayer
    tropic_retrieval: TropicRetrievalLayer
    tropic_applicability: TropicApplicabilityLayer
    ai_context: AIContextLayer
    control_ai: AIArmLayer
    tropic_ai: AIArmLayer
    deterministic_invariant: bool
    tropic_ids_in_evidence: bool
    knowledge_outside_context: bool
    passed: bool


class UnifiedAggregate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scenario_count: int
    deterministic_passed: bool
    drift_scenarios_evaluated: int
    drift_expected: int
    drift_actual: int
    total_tropic_candidates: int
    total_tropic_applicable: int
    total_tropic_direct: int
    total_tropic_conditional: int
    total_tropic_not_relevant: int
    total_tropic_unresolved: int
    total_ai_context_records: int
    total_context_leakage: int
    control_accepted_threats: int
    tropic_accepted_threats: int
    control_accepted_paths: int
    tropic_accepted_paths: int
    control_accepted_tests: int
    tropic_accepted_tests: int
    control_gt_precision: float | None = None
    tropic_gt_precision: float | None = None
    control_gt_recall: float | None = None
    tropic_gt_recall: float | None = None
    control_gt_f1: float | None = None
    tropic_gt_f1: float | None = None
    comparison_table: list[ComparisonRow] = Field(default_factory=list)


class ResearchQuestions(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rq1_deterministic_repeatable: bool
    rq2_drift_without_unknown_as_insecure: bool
    rq3_tropic_retrieval_returns_candidates: bool
    rq4_applicability_filters_ai_context: bool
    rq5_filtered_context_changes_mockllm: bool
    rq6_proposals_evaluable_against_gt: bool


class UnifiedResearchBenchmark(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    scenarios: list[ScenarioUnifiedResult] = Field(default_factory=list)
    aggregate: UnifiedAggregate
    research_questions: ResearchQuestions
    declared_winner: bool = False
    fixture: str = "impact_grounded_mock_for"
    invariants_ok: bool
    repeatability: bool
    passed: bool


def _f1(precision: float | None, recall: float | None) -> float | None:
    if precision is None or recall is None:
        return None
    denom = precision + recall
    if denom <= 0:
        return None
    return 2 * precision * recall / denom


def _proposals(result: ProjectAnalysisResult) -> ProjectAIProposals:
    return result.ai_proposals or ProjectAIProposals()


def _drift_layer(scenario_id: str) -> DriftLayer:
    mapped = _DRIFT_MAP.get(scenario_id)
    if mapped is None:
        return DriftLayer(status="not_evaluated")
    summary = run_drift_scenario(mapped)
    spec = get_drift_scenario(mapped)
    rows: list[DriftFindingRow] = []
    if spec.supported:
        intended = build_canonical_model(parse_mermaid(spec.intended_mermaid), "architecture.mmd")
        observed = build_configuration_model(spec.observed_configuration.model_copy(deep=True), artifact_name="observed.json")
        for item in compare_drift(intended, observed):
            rows.append(
                DriftFindingRow(
                    id=item.id,
                    property_name=item.property_name,
                    expected=item.expected,
                    observed=item.observed,
                    architecture_evidence_id=item.architecture_evidence_id,
                    implementation_evidence_id=item.implementation_evidence_id,
                    status=item.status.value,
                    confidence=item.confidence,
                )
            )
    return DriftLayer(
        status="evaluated",
        drift_scenario_id=mapped,
        expected_finding_count=summary.expected_finding_count,
        actual_finding_count=summary.finding_count,
        finding_ids=[item.id for item in rows],
        findings=rows,
        passed=summary.passed,
    )


def _ai_arm(result: ProjectAnalysisResult, scenario_id: str, context_ids: list[str]) -> AIArmLayer:
    proposals = _proposals(result)
    gt = evaluate_threat_proposals(scenario_id, list(proposals.threat_proposals))
    class_by_title = {item.proposal_title: item.classification for item in gt.matches}
    attributions: list[AttributionRow] = []
    context = set(context_ids)
    for item in proposals.threat_proposals:
        in_ctx = all(ref in context for ref in item.knowledge_refs) if item.knowledge_refs else True
        attributions.append(
            AttributionRow(
                proposal_title=item.title,
                target=item.target,
                classification=class_by_title.get(item.title, "not_evaluable"),
                knowledge_refs=list(item.knowledge_refs),
                evidence_refs=list(item.evidence_refs),
                context_record_ids=list(context_ids),
                knowledge_in_context=in_ctx,
            )
        )
    matched = sorted({item.matched_reference_id for item in gt.matches if item.matched_reference_id})
    return AIArmLayer(
        output_status=result.ai_output_status or "skipped",
        accepted_threats=len(proposals.threat_proposals),
        accepted_paths=len(proposals.attack_path_proposals),
        accepted_tests=len(proposals.test_proposals),
        rejected_count=len(result.ai_rejected_proposals),
        rejection_codes=sorted({item.error_code for item in result.ai_rejected_proposals}),
        accepted_titles=[item.title for item in proposals.threat_proposals],
        true_positive_count=gt.true_positive_count,
        false_positive_count=gt.false_positive_count,
        not_evaluable_count=gt.not_evaluable_proposal_count,
        reviewed_reference_count=gt.reviewed_reference_count,
        unmatched_reference_ids=list(gt.unmatched_reference_ids),
        matched_reference_ids=matched,
        candidate_precision=gt.candidate_precision,
        candidate_recall=gt.candidate_recall,
        candidate_f1=gt.candidate_f1,
        attributions=attributions,
    )


def _tropic_in_evidence(arm: AIArmLayer) -> bool:
    return any(ref.startswith(_TROPIC_PREFIXES) for row in arm.attributions for ref in row.evidence_refs)


def _knowledge_outside(arm: AIArmLayer) -> bool:
    return any(row.knowledge_refs and not row.knowledge_in_context for row in arm.attributions)


def _run_ai(text: str, name: str, scenario_id: str, model, use_tropic: bool) -> ProjectAnalysisResult:
    llm = impact_grounded_mock_for(scenario_id, model)
    return analyze_project(
        text,
        intended_artifact_name=name,
        run_ai=True,
        llm=llm,
        use_tropic_knowledge=use_tropic,
    )


def _scenario(scenario_id: str) -> ScenarioUnifiedResult:
    spec = SCENARIOS[scenario_id]
    text = load_architecture_text(spec)
    name = spec.architecture_file
    baseline = analyze_project(text, intended_artifact_name=name, run_ai=False)
    model = baseline.analysis
    counts = pipeline_counts(model)
    fp = fingerprint(model)
    gateway_match = None
    if scenario_id == GATEWAY_SCENARIO_ID:
        gateway_match = counts.model_dump() == GATEWAY_EXPECTED_COUNTS[(GATEWAY_SCENARIO_ID, GATEWAY_REFERENCE_VERSION)]
    retrieval = evaluate_tropic_retrieval_scenario(scenario_id)
    applicability = evaluate_tropic_applicability_scenario(scenario_id)
    context = evaluate_tropic_ai_context_scenario(scenario_id)
    control = _run_ai(text, name, scenario_id, model, False)
    tropic = _run_ai(text, name, scenario_id, model, True)
    control_arm = _ai_arm(control, scenario_id, [])
    tropic_arm = _ai_arm(tropic, scenario_id, list(context.ai_context_record_ids))
    invariant = (
        fingerprint(control.analysis) == fp
        and fingerprint(tropic.analysis) == fp
        and pipeline_counts(control.analysis) == counts
        and pipeline_counts(tropic.analysis) == counts
    )
    tropic_ev = _tropic_in_evidence(control_arm) or _tropic_in_evidence(tropic_arm)
    outside = _knowledge_outside(control_arm) or _knowledge_outside(tropic_arm)
    drift = _drift_layer(scenario_id)
    passed = invariant and not tropic_ev and not outside and (gateway_match is not False)
    if drift.status == "evaluated" and drift.passed is False:
        passed = False
    return ScenarioUnifiedResult(
        scenario_id=scenario_id,
        deterministic=DeterministicLayer(counts=counts, canonical_fingerprint=fp, gateway_baseline_match=gateway_match),
        drift=drift,
        tropic_retrieval=TropicRetrievalLayer(
            candidate_count=retrieval.retrieved_records,
            candidate_record_ids=list(retrieval.retrieved_record_ids),
        ),
        tropic_applicability=TropicApplicabilityLayer(
            direct_count=applicability.applicable_direct_count,
            conditional_count=applicability.applicable_conditional_count,
            not_relevant_count=applicability.filtered_not_relevant_count,
            unresolved_count=applicability.unresolved_count,
            applicable_record_ids=list(applicability.applicable_record_ids),
        ),
        ai_context=AIContextLayer(
            applicable_count=context.ai_context_count,
            direct_count=context.direct_count,
            conditional_count=context.conditional_count,
            context_record_ids=list(context.ai_context_record_ids),
            leakage_count=context.not_relevant_leakage_count,
        ),
        control_ai=control_arm,
        tropic_ai=tropic_arm,
        deterministic_invariant=invariant,
        tropic_ids_in_evidence=tropic_ev,
        knowledge_outside_context=outside,
        passed=passed,
    )


def _aggregate(rows: list[ScenarioUnifiedResult]) -> UnifiedAggregate:
    def _arm_metrics(attr: str) -> tuple[float | None, float | None, float | None]:
        tp = sum(getattr(item, attr).true_positive_count for item in rows)
        fp = sum(getattr(item, attr).false_positive_count for item in rows)
        matched = sum(len(getattr(item, attr).matched_reference_ids) for item in rows)
        positives = sum(getattr(item, attr).reviewed_reference_count for item in rows)
        precision = quality_rate(tp, tp + fp)
        recall = quality_rate(matched, positives)
        return precision, recall, _f1(precision, recall)

    c_p, c_r, c_f = _arm_metrics("control_ai")
    t_p, t_r, t_f = _arm_metrics("tropic_ai")
    table = []
    for item in rows:
        notes = "identical_arms" if item.control_ai.accepted_titles == item.tropic_ai.accepted_titles else "context_gated_delta"
        table.append(
            ComparisonRow(
                scenario_id=item.scenario_id,
                control_tp_fp_ne=f"{item.control_ai.true_positive_count}/{item.control_ai.false_positive_count}/{item.control_ai.not_evaluable_count}",
                tropic_tp_fp_ne=f"{item.tropic_ai.true_positive_count}/{item.tropic_ai.false_positive_count}/{item.tropic_ai.not_evaluable_count}",
                context_count=item.ai_context.applicable_count,
                notes=notes,
            )
        )
    drift_rows = [item.drift for item in rows if item.drift.status == "evaluated"]
    return UnifiedAggregate(
        scenario_count=len(rows),
        deterministic_passed=all(item.deterministic_invariant for item in rows)
        and all(item.deterministic.gateway_baseline_match is not False for item in rows),
        drift_scenarios_evaluated=len(drift_rows),
        drift_expected=sum(item.expected_finding_count or 0 for item in drift_rows),
        drift_actual=sum(item.actual_finding_count or 0 for item in drift_rows),
        total_tropic_candidates=sum(item.tropic_retrieval.candidate_count for item in rows),
        total_tropic_applicable=sum(item.ai_context.applicable_count for item in rows),
        total_tropic_direct=sum(item.tropic_applicability.direct_count for item in rows),
        total_tropic_conditional=sum(item.tropic_applicability.conditional_count for item in rows),
        total_tropic_not_relevant=sum(item.tropic_applicability.not_relevant_count for item in rows),
        total_tropic_unresolved=sum(item.tropic_applicability.unresolved_count for item in rows),
        total_ai_context_records=sum(item.ai_context.applicable_count for item in rows),
        total_context_leakage=sum(item.ai_context.leakage_count for item in rows),
        control_accepted_threats=sum(item.control_ai.accepted_threats for item in rows),
        tropic_accepted_threats=sum(item.tropic_ai.accepted_threats for item in rows),
        control_accepted_paths=sum(item.control_ai.accepted_paths for item in rows),
        tropic_accepted_paths=sum(item.tropic_ai.accepted_paths for item in rows),
        control_accepted_tests=sum(item.control_ai.accepted_tests for item in rows),
        tropic_accepted_tests=sum(item.tropic_ai.accepted_tests for item in rows),
        control_gt_precision=c_p,
        tropic_gt_precision=t_p,
        control_gt_recall=c_r,
        tropic_gt_recall=t_r,
        control_gt_f1=c_f,
        tropic_gt_f1=t_f,
        comparison_table=table,
    )


def _repeat_key(rows: list[ScenarioUnifiedResult], aggregate: UnifiedAggregate) -> dict[str, Any]:
    return {
        "ids": [item.scenario_id for item in rows],
        "fps": [item.deterministic.canonical_fingerprint for item in rows],
        "drift": [item.drift.finding_ids for item in rows],
        "candidates": [item.tropic_retrieval.candidate_record_ids for item in rows],
        "applicable": [item.tropic_applicability.applicable_record_ids for item in rows],
        "context": [item.ai_context.context_record_ids for item in rows],
        "control_titles": [item.control_ai.accepted_titles for item in rows],
        "tropic_titles": [item.tropic_ai.accepted_titles for item in rows],
        "control_class": [
            [(row.proposal_title, row.classification) for row in item.control_ai.attributions] for item in rows
        ],
        "tropic_class": [
            [(row.proposal_title, row.classification) for row in item.tropic_ai.attributions] for item in rows
        ],
        "aggregate": aggregate.model_dump(mode="json"),
    }


def _collect() -> tuple[list[ScenarioUnifiedResult], UnifiedAggregate]:
    rows = [_scenario(scenario_id) for scenario_id in SCENARIOS]
    return rows, _aggregate(rows)


def evaluate_unified_research_benchmark() -> UnifiedResearchBenchmark:
    first_rows, first_agg = _collect()
    second_rows, second_agg = _collect()
    repeatable = _repeat_key(first_rows, first_agg) == _repeat_key(second_rows, second_agg)
    gateway = next(item for item in first_rows if item.scenario_id == GATEWAY_SCENARIO_ID)
    gateway_ok = (
        gateway.deterministic.gateway_baseline_match is True
        and gateway.tropic_retrieval.candidate_count == 12
        and gateway.ai_context.applicable_count == 7
        and gateway.tropic_applicability.direct_count == 4
        and gateway.tropic_applicability.conditional_count == 3
        and gateway.tropic_applicability.not_relevant_count == 5
        and gateway.ai_context.context_record_ids == GATEWAY_AI_CONTEXT_RECORD_IDS
        and not (set(FORBIDDEN_CONTEXT_IDS) & set(gateway.ai_context.context_record_ids))
        and not any(item.startswith("fido:") for item in gateway.ai_context.context_record_ids)
        and gateway.ai_context.leakage_count == 0
    )
    invariants = all(item.deterministic_invariant for item in first_rows) and not any(
        item.tropic_ids_in_evidence or item.knowledge_outside_context for item in first_rows
    )
    rq = ResearchQuestions(
        rq1_deterministic_repeatable=repeatable and invariants,
        rq2_drift_without_unknown_as_insecure=all(
            item.drift.passed is not False for item in first_rows if item.drift.status == "evaluated"
        ),
        rq3_tropic_retrieval_returns_candidates=any(item.tropic_retrieval.candidate_count > 0 for item in first_rows),
        rq4_applicability_filters_ai_context=first_agg.total_context_leakage == 0 and gateway_ok,
        rq5_filtered_context_changes_mockllm=first_agg.control_accepted_threats != first_agg.tropic_accepted_threats,
        rq6_proposals_evaluable_against_gt=any(
            item.control_ai.true_positive_count or item.tropic_ai.true_positive_count or item.control_ai.false_positive_count
            for item in first_rows
        ),
    )
    passed = (
        len(first_rows) == 8
        and gateway_ok
        and invariants
        and repeatable
        and all(item.passed for item in first_rows)
        and first_agg.scenario_count == 8
        and not any(item.tropic_ids_in_evidence for item in first_rows)
    )
    return UnifiedResearchBenchmark(
        scenarios=first_rows,
        aggregate=first_agg,
        research_questions=rq,
        declared_winner=False,
        fixture="impact_grounded_mock_for",
        invariants_ok=invariants,
        repeatability=repeatable,
        passed=passed,
    )
