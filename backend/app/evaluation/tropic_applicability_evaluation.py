"""Evaluation of post-retrieval TROPIC applicability against Task 1.56 labels.

This does not measure LLM quality or vulnerability-detection accuracy.
Filter classification ≠ catalog-wide ground truth.
Unresolved is not the same as not_relevant.
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from app.ai.knowledge import retrieve_applicable_tropic_knowledge, retrieve_tropic_knowledge
from app.evaluation.dataset.expected import SCENARIOS
from app.evaluation.metrics import quality_rate
from app.evaluation.tropic_retrieval_evaluation import _build_model
from app.evaluation.tropic_retrieval_references import reference_for
from app.knowledge.tropic.applicability import TropicApplicabilityDecision

SCHEMA_VERSION = "tropic_applicability_eval_v1"
_REVIEWED = frozenset({"direct", "conditional", "not_relevant"})


class ApplicabilityHitEval(BaseModel):
    model_config = ConfigDict(extra="forbid")

    record_id: str
    filter_classification: str
    v2_relevance: str
    agreement: bool | None = None
    rationale: str
    matched_architecture_concepts: list[str] = Field(default_factory=list)
    supporting_pid_ids: list[str] = Field(default_factory=list)
    supporting_tid_ids: list[str] = Field(default_factory=list)


class ScenarioApplicabilityEval(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    scenario_id: str
    candidate_record_ids: list[str]
    applicable_record_ids: list[str]
    hits: list[ApplicabilityHitEval] = Field(default_factory=list)
    candidate_count: int
    applicable_direct_count: int
    applicable_conditional_count: int
    filtered_not_relevant_count: int
    unresolved_count: int
    direct_precision: float | None = None
    direct_recall: float | None = None
    conditional_coverage: float | None = None


class TropicApplicabilityEvalAggregate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    scenarios_evaluated: int
    candidate_count: int
    applicable_direct_count: int
    applicable_conditional_count: int
    filtered_not_relevant_count: int
    unresolved_count: int
    direct_precision: float | None = None
    direct_recall: float | None = None
    conditional_coverage: float | None = None
    candidate_ids_unchanged: bool
    scenarios: list[ScenarioApplicabilityEval] = Field(default_factory=list)


def evaluate_tropic_applicability_scenario(scenario_id: str) -> ScenarioApplicabilityEval:
    if scenario_id not in SCENARIOS:
        raise KeyError(f"Unknown scenario {scenario_id!r}")
    model = _build_model(scenario_id)
    candidates = retrieve_tropic_knowledge(model)
    filtered = retrieve_applicable_tropic_knowledge(model)
    assert filtered.candidates.record_ids() == candidates.record_ids()
    hits = [_hit_eval(scenario_id, decision) for decision in filtered.decisions]
    filter_direct = {item.record_id for item in hits if item.filter_classification == "direct"}
    v2_direct = {item.record_id for item in hits if item.v2_relevance == "direct"}
    v2_conditional = {item.record_id for item in hits if item.v2_relevance == "conditional"}
    filter_conditional = {item.record_id for item in hits if item.filter_classification == "conditional"}
    reviewed_filter_direct = [
        item for item in hits if item.filter_classification == "direct" and item.v2_relevance in _REVIEWED
    ]
    return ScenarioApplicabilityEval(
        scenario_id=scenario_id,
        candidate_record_ids=candidates.record_ids(),
        applicable_record_ids=filtered.applicable.record_ids(),
        hits=hits,
        candidate_count=len(candidates.hits),
        applicable_direct_count=sum(1 for item in hits if item.filter_classification == "direct"),
        applicable_conditional_count=sum(1 for item in hits if item.filter_classification == "conditional"),
        filtered_not_relevant_count=sum(1 for item in hits if item.filter_classification == "not_relevant"),
        unresolved_count=sum(1 for item in hits if item.filter_classification == "unresolved"),
        direct_precision=quality_rate(
            sum(1 for item in reviewed_filter_direct if item.v2_relevance == "direct"),
            len(reviewed_filter_direct),
        ),
        direct_recall=quality_rate(len(filter_direct & v2_direct), len(v2_direct)),
        conditional_coverage=quality_rate(len(filter_conditional & v2_conditional), len(v2_conditional)),
    )


def evaluate_tropic_applicability() -> TropicApplicabilityEvalAggregate:
    rows = [evaluate_tropic_applicability_scenario(scenario_id) for scenario_id in SCENARIOS]
    reviewed_filter_direct = [
        hit
        for row in rows
        for hit in row.hits
        if hit.filter_classification == "direct" and hit.v2_relevance in _REVIEWED
    ]
    filter_direct_keys = {
        (row.scenario_id, hit.record_id) for row in rows for hit in row.hits if hit.filter_classification == "direct"
    }
    filter_conditional = {
        (row.scenario_id, hit.record_id)
        for row in rows
        for hit in row.hits
        if hit.filter_classification == "conditional"
    }
    v2_direct_keys = {(row.scenario_id, hit.record_id) for row in rows for hit in row.hits if hit.v2_relevance == "direct"}
    v2_cond_keys = {
        (row.scenario_id, hit.record_id) for row in rows for hit in row.hits if hit.v2_relevance == "conditional"
    }
    candidate_unchanged = True
    for row in rows:
        model_ids = retrieve_tropic_knowledge(_build_model(row.scenario_id)).record_ids()
        if row.candidate_record_ids != model_ids:
            candidate_unchanged = False
    return TropicApplicabilityEvalAggregate(
        scenarios_evaluated=len(rows),
        candidate_count=sum(row.candidate_count for row in rows),
        applicable_direct_count=sum(row.applicable_direct_count for row in rows),
        applicable_conditional_count=sum(row.applicable_conditional_count for row in rows),
        filtered_not_relevant_count=sum(row.filtered_not_relevant_count for row in rows),
        unresolved_count=sum(row.unresolved_count for row in rows),
        direct_precision=quality_rate(
            sum(1 for item in reviewed_filter_direct if item.v2_relevance == "direct"),
            len(reviewed_filter_direct),
        ),
        direct_recall=quality_rate(len(filter_direct_keys & v2_direct_keys), len(v2_direct_keys)),
        conditional_coverage=quality_rate(len(filter_conditional & v2_cond_keys), len(v2_cond_keys)),
        candidate_ids_unchanged=candidate_unchanged,
        scenarios=rows,
    )


def _hit_eval(scenario_id: str, decision: TropicApplicabilityDecision) -> ApplicabilityHitEval:
    ref = reference_for(scenario_id, decision.record_id)
    v2 = ref.relevance if ref is not None else "not_reviewed"
    agreement: bool | None
    if v2 == "not_reviewed" or decision.classification == "unresolved":
        agreement = None
    else:
        agreement = decision.classification == v2
    return ApplicabilityHitEval(
        record_id=decision.record_id,
        filter_classification=decision.classification,
        v2_relevance=v2,
        agreement=agreement,
        rationale=decision.rationale,
        matched_architecture_concepts=list(decision.matched_architecture_concepts),
        supporting_pid_ids=list(decision.supporting_pid_ids),
        supporting_tid_ids=list(decision.supporting_tid_ids),
    )
