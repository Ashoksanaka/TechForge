from __future__ import annotations

import time
from datetime import datetime
from statistics import mean

from pydantic import BaseModel, ConfigDict, Field

from app.ai.provider import GeminiProvider, LLMProvider, NVIDIAKimiProvider
from app.ai.reasoning import run_ai_analysis
from app.ai.schemas import utc_now
from app.evaluation.dataset.loader import UnknownScenarioError, build_baseline, load_scenario
from app.evaluation.dataset.mocks import mock_provider_for
from app.evaluation.evaluator import evaluate_model
from app.evaluation.metrics import EvaluationReport
from app.evaluation.pacing import PacedLLMProvider


class ExperimentConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scenario_ids: list[str]
    provider: str = "mock"
    model: str = "mock"
    prompt_versions: str = "THREAT_REASONING_PROMPT_V1+ATTACK_PATH_PROMPT_V1+SECURITY_TEST_PROMPT_V1"
    reasoning_effort: str = "high"
    repeat_count: int = Field(default=1, ge=1)


class DeterministicMetrics(BaseModel):
    model_config = ConfigDict(extra="forbid")

    attack_surface_count: int
    threat_count: int
    attack_tree_count: int
    security_test_count: int
    attack_surface_ids: list[str]
    threat_ids: list[str]
    attack_tree_ids: list[str]
    security_test_ids: list[str]


class AIMetrics(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ai_proposal_count: int
    accepted_ai_proposals: int
    duplicate_rate: float | None
    ai_additive_value_rate: float | None
    ai_unique_additive_candidate_count: int = 0
    ai_unique_additive_value_rate: float | None = None
    evidence_validation_rate: float | None
    unsupported_entity_rate: float | None
    safety_rejection_rate: float | None
    concept_coverage: float | None
    unknown_semantics_violation_count: int
    ai_output_status: str = "evaluated"


class ExperimentResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scenario_id: str
    provider: str
    model: str
    run_number: int
    timestamp: datetime
    deterministic_metrics: DeterministicMetrics
    ai_metrics: AIMetrics
    evaluation_report: EvaluationReport
    duration_ms: int
    errors: list[str] = Field(default_factory=list)


class MetricAggregate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    mean: float
    minimum: float
    maximum: float


def run_experiment(
    scenario_id: str,
    provider: LLMProvider | None = None,
    *,
    run_number: int = 1,
    provider_name: str | None = None,
) -> ExperimentResult:
    started = time.perf_counter()
    spec = load_scenario(scenario_id)
    model = build_baseline(spec)
    chosen = provider or mock_provider_for(scenario_id, model)
    ai = run_ai_analysis(model, chosen)
    report = evaluate_model(model, ai, spec.expected_concepts)
    duration_ms = int((time.perf_counter() - started) * 1000)
    det = DeterministicMetrics(
        attack_surface_count=len(model.attack_surfaces),
        threat_count=len(model.threats),
        attack_tree_count=len(model.attack_trees),
        security_test_count=len(model.security_tests),
        attack_surface_ids=[item.id for item in model.attack_surfaces],
        threat_ids=[item.id for item in model.threats],
        attack_tree_ids=[item.id for item in model.attack_trees],
        security_test_ids=[item.id for item in model.security_tests],
    )
    accepted = (
        report.accepted_ai_threat_count + report.accepted_ai_attack_path_count + report.accepted_ai_test_count
    )
    proposals = report.ai_threat_proposal_count + report.ai_attack_path_count + report.ai_test_proposal_count
    name = provider_name or report.provider
    return ExperimentResult(
        scenario_id=scenario_id,
        provider=name,
        model=report.model,
        run_number=run_number,
        timestamp=utc_now(),
        deterministic_metrics=det,
        ai_metrics=AIMetrics(
            ai_proposal_count=proposals,
            accepted_ai_proposals=accepted,
            duplicate_rate=report.ai_duplicate_rate,
            ai_additive_value_rate=report.ai_additive_value_rate,
            ai_unique_additive_candidate_count=report.ai_unique_additive_candidate_count,
            ai_unique_additive_value_rate=report.ai_unique_additive_value_rate,
            evidence_validation_rate=report.evidence_validation_rate,
            unsupported_entity_rate=report.unsupported_entity_rate,
            safety_rejection_rate=report.safety_rejection_rate,
            concept_coverage=report.concept_coverage,
            unknown_semantics_violation_count=report.unknown_semantics_violation_count,
            ai_output_status=report.ai_output_status,
        ),
        evaluation_report=report,
        duration_ms=duration_ms,
        errors=[item.message for item in ai.errors],
    )


def run_experiments(config: ExperimentConfig) -> list[ExperimentResult]:
    results: list[ExperimentResult] = []
    gemini: PacedLLMProvider | None = None
    if config.provider == "gemini":
        gemini = PacedLLMProvider(GeminiProvider())
    for scenario_id in config.scenario_ids:
        for run in range(1, config.repeat_count + 1):
            if config.provider == "nvidia":
                provider = NVIDIAKimiProvider()
                results.append(
                    run_experiment(scenario_id, provider, run_number=run, provider_name="nvidia")
                )
            elif config.provider == "gemini" and gemini is not None:
                results.append(
                    run_experiment(scenario_id, gemini, run_number=run, provider_name="gemini")
                )
            else:
                results.append(run_experiment(scenario_id, run_number=run, provider_name="mock"))
    return results


def aggregate_metrics(results: list[ExperimentResult], field: str) -> MetricAggregate:
    values = [float(getattr(item.ai_metrics, field)) for item in results if getattr(item.ai_metrics, field) is not None]
    if not values:
        return MetricAggregate(name=field, mean=0.0, minimum=0.0, maximum=0.0)
    return MetricAggregate(name=field, mean=mean(values), minimum=min(values), maximum=max(values))
