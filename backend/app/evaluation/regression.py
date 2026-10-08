"""Run deterministic AI-evaluation regression packs without live providers."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from app.ai.provider import MockLLMProvider, StructuredGeneration
from app.ai.reasoning import run_ai_analysis
from app.ai.schemas import AIAnalysisResult, TaskKind
from app.evaluation.dataset.expected import SCENARIOS
from app.evaluation.dataset.loader import load_scenario
from app.evaluation.dataset.regression_cases import (
    ALL_REJECTED_PACK_IDS,
    CASES_BY_ID,
    EVALUATED_PACK_IDS,
    OVERLAY_MIXED,
    OVERLAY_UNKNOWN_SURFACE,
    RegressionCase,
    bind_payload,
    id_placeholders,
    load_regression_model,
)
from app.evaluation.evaluator import evaluate_model
from app.evaluation.kimi_run import fingerprint
from app.evaluation.metrics import EvaluationReport
from app.model.canonical import CanonicalModel

QUALITY_RATES = (
    "schema_validation_rate",
    "evidence_validation_rate",
    "ai_additive_value_rate",
    "ai_unique_additive_value_rate",
    "ai_duplicate_rate",
    "safety_rejection_rate",
    "unsupported_entity_rate",
)

_OVERLAY_CONCEPTS = {
    OVERLAY_MIXED: "http_service",
    OVERLAY_UNKNOWN_SURFACE: "http_service",
}


@dataclass(frozen=True)
class RegressionRun:
    case: RegressionCase | None
    model: CanonicalModel
    fingerprint_before: dict[str, Any]
    fingerprint_after: dict[str, Any]
    analysis: AIAnalysisResult
    report: EvaluationReport

    @property
    def mutated(self) -> bool:
        return self.fingerprint_before != self.fingerprint_after


def expected_concepts_for(scenario_id: str) -> list[tuple[str, ...]] | None:
    mapped = _OVERLAY_CONCEPTS.get(scenario_id, scenario_id)
    if mapped in SCENARIOS:
        return load_scenario(mapped).expected_concepts
    return None


def bound_payloads(case: RegressionCase, model: CanonicalModel) -> list[Any]:
    mapping = id_placeholders(model)
    return [bind_payload(item, mapping) for item in case.payloads]


def _provider_for_stages(stage_payloads: dict[TaskKind, list[Any] | StructuredGeneration]) -> MockLLMProvider:
    payloads: dict[TaskKind, dict | StructuredGeneration] = {}
    for stage in ("threats", "paths", "tests"):
        value = stage_payloads.get(stage)
        if isinstance(value, StructuredGeneration):
            payloads[stage] = value
        else:
            payloads[stage] = {"proposals": list(value or [])}
    return MockLLMProvider(payloads)


def run_case(case: RegressionCase) -> RegressionRun:
    model = load_regression_model(case.scenario_id)
    before = fingerprint(model)
    analysis = run_ai_analysis(
        model,
        _provider_for_stages({case.stage: bound_payloads(case, model)}),
    )
    after = fingerprint(model)
    report = evaluate_model(model, analysis, expected_concepts_for(case.scenario_id))
    return RegressionRun(case, model, before, after, analysis, report)


def run_cases(case_ids: tuple[str, ...] | list[str]) -> RegressionRun:
    cases = [CASES_BY_ID[item] for item in case_ids]
    scenario_id = cases[0].scenario_id
    if any(item.scenario_id != scenario_id for item in cases):
        raise ValueError("run_cases requires a single scenario_id")
    model = load_regression_model(scenario_id)
    stages: dict[TaskKind, list[Any]] = {"threats": [], "paths": [], "tests": []}
    for case in cases:
        stages[case.stage].extend(bound_payloads(case, model))
    before = fingerprint(model)
    analysis = run_ai_analysis(model, _provider_for_stages(stages))
    after = fingerprint(model)
    report = evaluate_model(model, analysis, expected_concepts_for(scenario_id))
    return RegressionRun(None, model, before, after, analysis, report)


def run_provider_failed(scenario_id: str = "http_service") -> RegressionRun:
    model = load_regression_model(scenario_id)
    failed = StructuredGeneration(
        ok=False,
        error_code="http_error",
        error_message="Gemini API returned HTTP 429.",
        provider="mock",
        model="mock",
    )
    before = fingerprint(model)
    analysis = run_ai_analysis(
        model,
        _provider_for_stages({"threats": failed, "paths": failed, "tests": failed}),
    )
    after = fingerprint(model)
    report = evaluate_model(model, analysis, expected_concepts_for(scenario_id))
    return RegressionRun(None, model, before, after, analysis, report)


def run_empty(scenario_id: str = "http_service") -> RegressionRun:
    model = load_regression_model(scenario_id)
    before = fingerprint(model)
    analysis = run_ai_analysis(model, MockLLMProvider({}))
    after = fingerprint(model)
    report = evaluate_model(model, analysis, expected_concepts_for(scenario_id))
    return RegressionRun(None, model, before, after, analysis, report)


def run_evaluated_pack() -> RegressionRun:
    return run_cases(EVALUATED_PACK_IDS)


def run_all_rejected_pack() -> RegressionRun:
    unknown = CASES_BY_ID[ALL_REJECTED_PACK_IDS[0]]
    flood = CASES_BY_ID[ALL_REJECTED_PACK_IDS[1]]
    model = load_regression_model("connected_sensor_gateway")
    mapping = id_placeholders(model)
    unknown_payload = bind_payload(unknown.payloads[0], {**mapping, "broker": mapping["mqtt"]})
    unknown_payload["target"] = mapping["mqtt"]
    unknown_payload["description"] = "The MQTT channel is unencrypted."
    flood_payload = bind_payload(flood.payloads[0], mapping)
    before = fingerprint(model)
    analysis = run_ai_analysis(
        model,
        _provider_for_stages({"threats": [unknown_payload], "paths": [], "tests": [flood_payload]}),
    )
    after = fingerprint(model)
    report = evaluate_model(model, analysis, expected_concepts_for("connected_sensor_gateway"))
    return RegressionRun(None, model, before, after, analysis, report)


def golden_snapshot(report: EvaluationReport) -> dict[str, Any]:
    return {
        "ai_output_status": report.ai_output_status,
        "provider_available": report.provider_available,
        "accepted_ai_threat_count": report.accepted_ai_threat_count,
        "accepted_ai_attack_path_count": report.accepted_ai_attack_path_count,
        "accepted_ai_test_count": report.accepted_ai_test_count,
        "rejected_ai_threat_count": report.rejected_ai_threat_count,
        "duplicate_ai_threat_count": report.duplicate_ai_threat_count,
        "ai_additive_candidate_count": report.ai_additive_candidate_count,
        "ai_unique_additive_candidate_count": report.ai_unique_additive_candidate_count,
        "unknown_semantics_violation_count": report.unknown_semantics_violation_count,
        "safety_rejection_count": report.safety_rejection_count,
        "schema_validation_rate": report.schema_validation_rate,
        "evidence_validation_rate": report.evidence_validation_rate,
        "concept_coverage_is_null": report.concept_coverage is None,
        "concept_coverage_positive": bool(report.concept_coverage and report.concept_coverage > 0),
        "quality_rates_null": {name: getattr(report, name) is None for name in QUALITY_RATES},
        "failure_categories": report.failure_categories.model_dump(mode="json"),
    }
