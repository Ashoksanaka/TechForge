"""Evaluation of TROPIC knowledge that actually enters the AI prompt.

This is not vulnerability-detection accuracy. Candidate retrieval is unchanged.
not_relevant leakage into AI context must be zero on reviewed scenarios.
"""

from __future__ import annotations

import json

from pydantic import BaseModel, ConfigDict, Field

from app.ai.knowledge import (
    TropicAIContext,
    build_tropic_ai_context,
    retrieve_applicable_tropic_knowledge,
    retrieve_tropic_knowledge,
    tropic_ai_context_from_candidates,
)
from app.ai.provider import MockLLMProvider
from app.ai.reasoning import run_ai_analysis
from app.evaluation.dataset.expected import SCENARIOS
from app.evaluation.metrics import quality_rate
from app.evaluation.tropic_applicability_holdout import _hit_from_record
from app.evaluation.tropic_retrieval_evaluation import _build_model
from app.evaluation.tropic_retrieval_references import reference_for
from app.knowledge.tropic.overlay import load_tropic_overlay
from app.knowledge.tropic.retrieve import TropicKnowledgeContext
from app.model.canonical import CanonicalModel

SCHEMA_VERSION = "tropic_ai_context_eval_v1"
_REVIEWED = frozenset({"direct", "conditional", "not_relevant"})
ADVERSARIAL_RECORD_IDS = (
    "physical:jtag_reactivation",
    "physical:fi_dbg",
    "fido:sca_deb",
    "physical:fi_voltage_instructionskip",
)


class ScenarioTropicAIContextEval(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    scenario_id: str
    candidate_record_ids: list[str]
    ai_context_record_ids: list[str]
    candidate_count: int
    direct_count: int
    conditional_count: int
    not_relevant_count: int
    unresolved_count: int
    ai_context_count: int
    excluded_not_relevant_count: int
    excluded_unresolved_count: int
    context_precision: float | None = None
    not_relevant_leakage_count: int
    not_relevant_leakage_rate: float | None = None
    classifications_in_context: list[str] = Field(default_factory=list)


class TropicAIContextEvalAggregate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    scenarios_evaluated: int
    candidate_ids_unchanged: bool
    scenarios: list[ScenarioTropicAIContextEval] = Field(default_factory=list)


class AdversarialContextEval(BaseModel):
    model_config = ConfigDict(extra="forbid")

    candidate_record_ids: list[str]
    ai_context_record_ids: list[str]
    classifications_in_context: list[str]
    not_relevant_in_context: bool
    unresolved_in_context: bool


def evaluate_tropic_ai_context_scenario(scenario_id: str) -> ScenarioTropicAIContextEval:
    if scenario_id not in SCENARIOS:
        raise KeyError(f"Unknown scenario {scenario_id!r}")
    model = _build_model(scenario_id)
    candidates = retrieve_tropic_knowledge(model)
    filtered = retrieve_applicable_tropic_knowledge(model)
    ai_ctx = build_tropic_ai_context(model)
    return _scenario_eval(scenario_id, candidates, filtered, ai_ctx)


def evaluate_tropic_ai_context() -> TropicAIContextEvalAggregate:
    rows = [evaluate_tropic_ai_context_scenario(scenario_id) for scenario_id in SCENARIOS]
    unchanged = True
    for row in rows:
        live = retrieve_tropic_knowledge(_build_model(row.scenario_id)).record_ids()
        if row.candidate_record_ids != live:
            unchanged = False
    return TropicAIContextEvalAggregate(
        scenarios_evaluated=len(rows),
        candidate_ids_unchanged=unchanged,
        scenarios=rows,
    )


def evaluate_adversarial_ai_context(model: CanonicalModel) -> AdversarialContextEval:
    overlay = load_tropic_overlay()
    hits = []
    for record_id in ADVERSARIAL_RECORD_IDS:
        record = overlay.get_record(record_id)
        if record is None:
            raise KeyError(f"Overlay record missing: {record_id}")
        hits.append(_hit_from_record(record))
    candidates = TropicKnowledgeContext(hits=hits)
    ai_ctx = tropic_ai_context_from_candidates(model, candidates)
    classes = [item.classification for item in ai_ctx.items]
    return AdversarialContextEval(
        candidate_record_ids=list(ADVERSARIAL_RECORD_IDS),
        ai_context_record_ids=ai_ctx.record_ids(),
        classifications_in_context=classes,
        not_relevant_in_context=any(item == "not_relevant" for item in classes),
        unresolved_in_context=any(item == "unresolved" for item in classes),
    )


def prompt_knowledge_record_ids(model: CanonicalModel, llm: MockLLMProvider) -> list[str]:
    ids: list[str] = []
    for _task, user in llm.calls:
        payload = json.loads(user)
        blob = payload.get("tropic_knowledge") or {}
        for item in blob.get("external_knowledge") or []:
            record_id = item.get("record_id")
            if isinstance(record_id, str) and record_id not in ids:
                ids.append(record_id)
    return ids


def capture_mock_ai_context(model: CanonicalModel, candidates: TropicKnowledgeContext | None = None) -> TropicAIContext:
    context = candidates or retrieve_tropic_knowledge(model)
    llm = MockLLMProvider({})
    run_ai_analysis(model, llm, knowledge_context=context)
    return tropic_ai_context_from_candidates(model, context)


def _scenario_eval(scenario_id, candidates, filtered, ai_ctx: TropicAIContext) -> ScenarioTropicAIContextEval:
    by_class = {label: 0 for label in ("direct", "conditional", "not_relevant", "unresolved")}
    for decision in filtered.decisions:
        by_class[decision.classification] += 1
    context_ids = ai_ctx.record_ids()
    reviewed_applicable = {
        hit.record_id
        for hit in filtered.candidates.hits
        if (ref := reference_for(scenario_id, hit.record_id)) is not None and ref.relevance in {"direct", "conditional"}
    }
    reviewed_not_relevant = {
        hit.record_id
        for hit in filtered.candidates.hits
        if (ref := reference_for(scenario_id, hit.record_id)) is not None and ref.relevance == "not_relevant"
    }
    leakage = [record_id for record_id in context_ids if record_id in reviewed_not_relevant]
    reviewed_context = [item for item in ai_ctx.items if reference_for(scenario_id, item.record_id) is not None and reference_for(scenario_id, item.record_id).relevance in _REVIEWED]
    return ScenarioTropicAIContextEval(
        scenario_id=scenario_id,
        candidate_record_ids=candidates.record_ids(),
        ai_context_record_ids=context_ids,
        candidate_count=len(candidates.hits),
        direct_count=by_class["direct"],
        conditional_count=by_class["conditional"],
        not_relevant_count=by_class["not_relevant"],
        unresolved_count=by_class["unresolved"],
        ai_context_count=len(ai_ctx.items),
        excluded_not_relevant_count=by_class["not_relevant"],
        excluded_unresolved_count=by_class["unresolved"],
        context_precision=quality_rate(
            sum(1 for item in reviewed_context if item.record_id in reviewed_applicable),
            len(reviewed_context),
        ),
        not_relevant_leakage_count=len(leakage),
        not_relevant_leakage_rate=quality_rate(len(leakage), len(context_ids)),
        classifications_in_context=[item.classification for item in ai_ctx.items],
    )
