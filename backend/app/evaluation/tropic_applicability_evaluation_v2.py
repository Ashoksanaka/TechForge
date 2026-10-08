"""Applicability evaluation v2: production scenarios plus synthetic physical fixtures.

Does not replace tropic_applicability_eval_v1. Does not edit frozen holdout labels.
This is not vulnerability-detection accuracy.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from app.ai.knowledge import architecture_capabilities, retrieve_tropic_knowledge
from app.evaluation.dataset.expected import SCENARIOS
from app.evaluation.physical_security_fixtures import SYNTHETIC_INJECTED_RECORD_IDS, synthetic_fixtures
from app.evaluation.tropic_applicability_evaluation import (
    ApplicabilityHitEval,
    evaluate_tropic_applicability_scenario,
    _hit_eval,
)
from app.evaluation.tropic_applicability_holdout import _hit_from_record
from app.evaluation.tropic_retrieval_evaluation import _build_model
from app.knowledge.tropic.applicability import filter_tropic_applicability
from app.model.canonical import CanonicalModel
from app.knowledge.tropic.overlay import load_tropic_overlay
from app.knowledge.tropic.retrieve import TropicKnowledgeContext

SCHEMA_VERSION = "tropic_applicability_eval_v2"
ScenarioKind = Literal["production", "synthetic"]


class ScenarioApplicabilityEvalV2(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    scenario_id: str
    scenario_kind: ScenarioKind
    candidate_record_ids: list[str]
    applicable_record_ids: list[str]
    hits: list[ApplicabilityHitEval] = Field(default_factory=list)
    candidate_count: int
    applicable_direct_count: int
    applicable_conditional_count: int
    filtered_not_relevant_count: int
    unresolved_count: int


class TropicApplicabilityEvalV2Aggregate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    scenarios_evaluated: int
    production_count: int
    synthetic_count: int
    candidate_ids_unchanged: bool
    scenarios: list[ScenarioApplicabilityEvalV2] = Field(default_factory=list)


def evaluate_tropic_applicability_v2() -> TropicApplicabilityEvalV2Aggregate:
    production = [_from_production(scenario_id) for scenario_id in SCENARIOS]
    synthetic = [_from_synthetic(scenario_id, model) for scenario_id, model in synthetic_fixtures().items()]
    rows = production + synthetic
    candidate_unchanged = all(
        item.candidate_record_ids == retrieve_tropic_knowledge(_build_model(item.scenario_id)).record_ids()
        for item in production
    )
    return TropicApplicabilityEvalV2Aggregate(
        scenarios_evaluated=len(rows),
        production_count=len(production),
        synthetic_count=len(synthetic),
        candidate_ids_unchanged=candidate_unchanged,
        scenarios=rows,
    )


def evaluate_synthetic_physical_scenario(scenario_id: str) -> ScenarioApplicabilityEvalV2:
    fixtures = synthetic_fixtures()
    if scenario_id not in fixtures:
        raise KeyError(f"Unknown synthetic scenario {scenario_id!r}")
    return _from_synthetic(scenario_id, fixtures[scenario_id])


def _from_production(scenario_id: str) -> ScenarioApplicabilityEvalV2:
    row = evaluate_tropic_applicability_scenario(scenario_id)
    return ScenarioApplicabilityEvalV2(
        scenario_id=row.scenario_id,
        scenario_kind="production",
        candidate_record_ids=row.candidate_record_ids,
        applicable_record_ids=row.applicable_record_ids,
        hits=row.hits,
        candidate_count=row.candidate_count,
        applicable_direct_count=row.applicable_direct_count,
        applicable_conditional_count=row.applicable_conditional_count,
        filtered_not_relevant_count=row.filtered_not_relevant_count,
        unresolved_count=row.unresolved_count,
    )


def _from_synthetic(scenario_id: str, model: CanonicalModel) -> ScenarioApplicabilityEvalV2:
    overlay = load_tropic_overlay()
    hits = []
    for record_id in SYNTHETIC_INJECTED_RECORD_IDS:
        record = overlay.get_record(record_id)
        if record is None:
            raise KeyError(f"Overlay record missing: {record_id}")
        hits.append(_hit_from_record(record))
    filtered = filter_tropic_applicability(
        architecture_capabilities(model),
        TropicKnowledgeContext(hits=hits),
        overlay,
    )
    eval_hits = [_hit_eval(scenario_id, decision) for decision in filtered.decisions]
    return ScenarioApplicabilityEvalV2(
        scenario_id=scenario_id,
        scenario_kind="synthetic",
        candidate_record_ids=[hit.record_id for hit in hits],
        applicable_record_ids=filtered.applicable.record_ids(),
        hits=eval_hits,
        candidate_count=len(hits),
        applicable_direct_count=sum(1 for item in eval_hits if item.filter_classification == "direct"),
        applicable_conditional_count=sum(1 for item in eval_hits if item.filter_classification == "conditional"),
        filtered_not_relevant_count=sum(1 for item in eval_hits if item.filter_classification == "not_relevant"),
        unresolved_count=sum(1 for item in eval_hits if item.filter_classification == "unresolved"),
    )
