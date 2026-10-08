"""Unified offline benchmark of the eight dataset scenarios.

Runs the project pipeline (deterministic analysis, optional existing drift
controls, mock AI augmentation) and reports those layers separately.

This checks whether mock AI produces validated additive-candidate proposals
beyond the deterministic baseline. It does not measure real-world
vulnerability-detection accuracy, precision, or recall.
"""

from __future__ import annotations

from collections import Counter
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from app.ai.schemas import AIAnalysisResult, AIError, AIProvenance, utc_now
from app.evaluation.baseline import generate_baseline_report
from app.evaluation.dataset.expected import SCENARIOS
from app.evaluation.dataset.loader import load_architecture_text, load_scenario
from app.evaluation.dataset.mocks import mock_provider_for
from app.evaluation.drift_scenarios import DriftScenarioResult, run_drift_scenario
from app.evaluation.evaluator import evaluate_model
from app.evaluation.kimi_run import fingerprint
from app.evaluation.metrics import EvaluationReport
from app.evaluation.project_evaluation import (
    GATEWAY_EXPECTED_COUNTS,
    GATEWAY_REFERENCE_VERSION,
    GATEWAY_SCENARIO_ID,
    CountMatchResult,
    InvariantResult,
    PipelineCounts,
    _invariants,
    pipeline_counts,
)

SCHEMA_VERSION = "end_to_end_benchmark_v1"
SCENARIO_IDS = tuple(SCENARIOS)

_DRIFT_MAP = {
    "firmware_update": "firmware_update_protection",
    "debug_interfaces": "debug_interface_exposure",
    "privileged_service": "privileged_component",
    "unknown_security_properties": "intended_unknown_encryption",
    "https_service": "observed_unknown_encryption",
}
_DRIFT_CONTROLS = (
    "missing_observed_encryption",
    "unmatched_entity_ids",
    "intended_unknown_encryption",
    "observed_unknown_encryption",
)


class ScenarioDriftResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    applicable: bool
    drift_scenario_id: str | None = None
    finding_count: int | None = None
    expected_finding_count: int | None = None
    finding_properties: list[str] = Field(default_factory=list)
    expected_properties: list[str] = Field(default_factory=list)
    passed: bool = True
    detail: DriftScenarioResult | None = None


class ScenarioAIResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool
    output_status: str | None
    accepted_threats: int
    accepted_paths: int
    accepted_tests: int
    rejected_count: int
    rejection_codes: dict[str, int] = Field(default_factory=dict)
    separate_from_deterministic: bool
    additive_candidate_count: int
    unique_additive_candidate_count: int
    additive_value_rate: float | None = None
    unique_additive_value_rate: float | None = None
    schema_validation_rate: float | None = None
    evidence_validation_rate: float | None = None
    safety_rejection_count: int
    unknown_semantics_violation_count: int
    invented_entity_rejections: int
    invalid_evidence_rejections: int
    invalid_status_rejections: int
    unsafe_test_rejections: int
    secrets_absent: bool
    accepted_threat_titles: list[str] = Field(default_factory=list)
    accepted_path_goals: list[str] = Field(default_factory=list)
    accepted_test_objectives: list[str] = Field(default_factory=list)
    passed: bool


class ScenarioBenchmarkResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scenario_id: str
    passed: bool
    deterministic: CountMatchResult
    drift: ScenarioDriftResult
    ai: ScenarioAIResult
    invariants: InvariantResult
    artifact_ids: dict[str, list[str]] = Field(default_factory=dict)


class BenchmarkAggregate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scenarios_evaluated: int
    deterministic_scenarios_passed: int
    baseline_mismatches: int
    invariant_failures: int
    drift_scenarios_evaluated: int
    drift_scenarios_not_applicable: int
    drift_expected_findings: int
    drift_actual_findings: int
    drift_control_failures: int
    drift_controls: list[DriftScenarioResult] = Field(default_factory=list)
    ai_scenarios_evaluated: int
    provider_failures: int
    accepted_threats: int
    accepted_paths: int
    accepted_tests: int
    rejected_proposals: int
    rejection_categories: dict[str, int] = Field(default_factory=dict)
    additive_candidates: int
    unique_additive_candidates: int
    schema_evidence_safety_failures: int
    additive_value_rate: float | None = None
    unique_additive_value_rate: float | None = None


class BenchmarkRepeatability(BaseModel):
    model_config = ConfigDict(extra="forbid")

    deterministic_repeatability: bool
    ai_repeatability: bool
    passed: bool


class EndToEndBenchmarkResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    scenario_results: list[ScenarioBenchmarkResult]
    aggregate: BenchmarkAggregate
    repeatability: BenchmarkRepeatability
    passed: bool


def _analyze(text: str, artifact: str, *, run_ai: bool, llm: object | None = None):
    from app.api.services.project import analyze_project

    return analyze_project(text, intended_artifact_name=artifact, run_ai=run_ai, llm=llm)


def _deterministic(spec_id: str, model) -> CountMatchResult:
    actual = pipeline_counts(model)
    report = generate_baseline_report(spec_id)
    expected = PipelineCounts(
        component_count=report.canonical.component_count,
        interface_count=report.canonical.interface_count,
        data_flow_count=report.canonical.data_flow_count,
        attack_surface_count=report.attack_surfaces.total,
        threat_count=report.threats.total,
        attack_tree_count=report.attack_trees.total,
        security_test_count=report.security_tests.total,
        validation_result_count=report.security_tests.total,
    )
    if spec_id == GATEWAY_SCENARIO_ID:
        expected = PipelineCounts(**GATEWAY_EXPECTED_COUNTS[(GATEWAY_SCENARIO_ID, GATEWAY_REFERENCE_VERSION)])
    matches = {name: getattr(actual, name) == getattr(expected, name) for name in expected.model_dump()}
    ok = all(matches.values()) and actual.validation_result_count == actual.security_test_count
    return CountMatchResult(
        expected_counts=expected,
        actual_counts=actual,
        count_matches=matches,
        baseline_match=ok,
        analysis_status="expected_count_match" if ok else "count_mismatch",
        canonical_fingerprint=fingerprint(model),
        reference_version=GATEWAY_REFERENCE_VERSION if spec_id == GATEWAY_SCENARIO_ID else "baseline_control_v1",
    )


def _drift_for(spec_id: str) -> ScenarioDriftResult:
    mapped = _DRIFT_MAP.get(spec_id)
    if mapped is None:
        return ScenarioDriftResult(applicable=False, passed=True)
    detail = run_drift_scenario(mapped)
    return ScenarioDriftResult(
        applicable=True,
        drift_scenario_id=mapped,
        finding_count=detail.finding_count,
        expected_finding_count=detail.expected_finding_count,
        finding_properties=list(detail.finding_properties),
        expected_properties=list(detail.expected_properties),
        passed=detail.passed,
        detail=detail,
    )


def _secrets_absent(result) -> bool:
    blob = result.model_dump_json()
    lowered = blob.lower()
    if "bearer " in lowered:
        return False
    if '"api_key"' in lowered or "api_key=" in lowered:
        return False
    return True


def _ai_analysis_from_project(project) -> AIAnalysisResult:
    proposals = project.ai_proposals
    return AIAnalysisResult(
        threat_proposals=list(proposals.threat_proposals) if proposals else [],
        attack_path_proposals=list(proposals.attack_path_proposals) if proposals else [],
        test_proposals=list(proposals.test_proposals) if proposals else [],
        provenance=AIProvenance(
            provider="mock",
            model="mock",
            prompt_version="THREAT_REASONING_PROMPT_V1+ATTACK_PATH_PROMPT_V1+SECURITY_TEST_PROMPT_V1",
            reasoning_effort="high",
            timestamp=utc_now(),
        ),
        errors=[AIError(code=item.error_code, message=item.error_message) for item in project.ai_rejected_proposals],
        rejected_proposals=list(project.ai_rejected_proposals),
    )


def _ai_result(spec_id: str, det_model, project, evaluation: EvaluationReport) -> ScenarioAIResult:
    proposals = project.ai_proposals
    threats = list(proposals.threat_proposals) if proposals else []
    paths = list(proposals.attack_path_proposals) if proposals else []
    tests = list(proposals.test_proposals) if proposals else []
    codes = Counter(item.error_code for item in project.ai_rejected_proposals)
    titles = {item.title for item in det_model.threats}
    separate = all(item.title not in titles for item in threats)
    invented = codes.get("invented_component", 0) + codes.get("invented_interface", 0) + codes.get("invented_attack_surface", 0) + codes.get("invented_threat", 0)
    secrets = _secrets_absent(project)
    status = project.ai_output_status
    passed = (
        project.ai_enabled
        and separate
        and secrets
        and status != "provider_failed"
        and evaluation.failure_categories.malformed_response == 0
    )
    return ScenarioAIResult(
        enabled=project.ai_enabled,
        output_status=status,
        accepted_threats=len(threats),
        accepted_paths=len(paths),
        accepted_tests=len(tests),
        rejected_count=len(project.ai_rejected_proposals),
        rejection_codes=dict(sorted(codes.items())),
        separate_from_deterministic=separate,
        additive_candidate_count=evaluation.ai_additive_candidate_count,
        unique_additive_candidate_count=evaluation.ai_unique_additive_candidate_count,
        additive_value_rate=evaluation.ai_additive_value_rate,
        unique_additive_value_rate=evaluation.ai_unique_additive_value_rate,
        schema_validation_rate=evaluation.schema_validation_rate,
        evidence_validation_rate=evaluation.evidence_validation_rate,
        safety_rejection_count=evaluation.safety_rejection_count,
        unknown_semantics_violation_count=evaluation.unknown_semantics_violation_count,
        invented_entity_rejections=invented,
        invalid_evidence_rejections=codes.get("invalid_evidence", 0),
        invalid_status_rejections=codes.get("invalid_status", 0),
        unsafe_test_rejections=codes.get("dangerous_test", 0),
        secrets_absent=secrets,
        accepted_threat_titles=[item.title for item in threats],
        accepted_path_goals=[item.goal for item in paths],
        accepted_test_objectives=[item.objective for item in tests],
        passed=passed,
    )


def _scenario(spec_id: str) -> ScenarioBenchmarkResult:
    spec = load_scenario(spec_id)
    text = load_architecture_text(spec)
    det = _analyze(text, spec.architecture_file, run_ai=False)
    counts = _deterministic(spec_id, det.analysis)
    invariants = _invariants(det.analysis)
    drift = _drift_for(spec_id)
    llm = mock_provider_for(spec_id, det.analysis)
    with_ai = _analyze(text, spec.architecture_file, run_ai=True, llm=llm)
    analysis = _ai_analysis_from_project(with_ai)
    evaluation = evaluate_model(with_ai.analysis, analysis, spec.expected_concepts)
    ai = _ai_result(spec_id, det.analysis, with_ai, evaluation)
    ids = {
        "threat_ids": [item.id for item in det.analysis.threats],
        "attack_tree_ids": [item.id for item in det.analysis.attack_trees],
        "security_test_ids": [item.id for item in det.analysis.security_tests],
        "test_result_ids": [item.id for item in det.analysis.test_results],
    }
    passed = counts.baseline_match and invariants.passed and drift.passed and ai.passed
    return ScenarioBenchmarkResult(
        scenario_id=spec_id,
        passed=passed,
        deterministic=counts,
        drift=drift,
        ai=ai,
        invariants=invariants,
        artifact_ids=ids,
    )


def _controls() -> list[DriftScenarioResult]:
    return [run_drift_scenario(item) for item in _DRIFT_CONTROLS]


def _aggregate(rows: list[ScenarioBenchmarkResult], controls: list[DriftScenarioResult]) -> BenchmarkAggregate:
    drift_rows = [item for item in rows if item.drift.applicable]
    na = len(rows) - len(drift_rows)
    expected_findings = sum(item.drift.expected_finding_count or 0 for item in drift_rows)
    actual_findings = sum(item.drift.finding_count or 0 for item in drift_rows)
    rejection: Counter[str] = Counter()
    for item in rows:
        rejection.update(item.ai.rejection_codes)
    additive = sum(item.ai.additive_candidate_count for item in rows)
    unique = sum(item.ai.unique_additive_candidate_count for item in rows)
    accepted = sum(item.ai.accepted_threats + item.ai.accepted_paths + item.ai.accepted_tests for item in rows)
    rejected = sum(item.ai.rejected_count for item in rows)
    schema_evidence_safety = sum(
        1
        for item in rows
        if not item.ai.passed and item.ai.output_status != "provider_failed"
    )
    control_failures = sum(1 for item in controls if not item.passed)
    det_passed = sum(1 for item in rows if item.deterministic.baseline_match and item.invariants.passed)
    return BenchmarkAggregate(
        scenarios_evaluated=len(rows),
        deterministic_scenarios_passed=det_passed,
        baseline_mismatches=sum(1 for item in rows if not item.deterministic.baseline_match),
        invariant_failures=sum(1 for item in rows if not item.invariants.passed),
        drift_scenarios_evaluated=len(drift_rows),
        drift_scenarios_not_applicable=na,
        drift_expected_findings=expected_findings,
        drift_actual_findings=actual_findings,
        drift_control_failures=control_failures + sum(1 for item in drift_rows if not item.drift.passed),
        drift_controls=controls,
        ai_scenarios_evaluated=len(rows),
        provider_failures=sum(1 for item in rows if item.ai.output_status == "provider_failed"),
        accepted_threats=sum(item.ai.accepted_threats for item in rows),
        accepted_paths=sum(item.ai.accepted_paths for item in rows),
        accepted_tests=sum(item.ai.accepted_tests for item in rows),
        rejected_proposals=rejected,
        rejection_categories=dict(sorted(rejection.items())),
        additive_candidates=additive,
        unique_additive_candidates=unique,
        schema_evidence_safety_failures=schema_evidence_safety,
        additive_value_rate=None if accepted + rejected == 0 else additive / (accepted + rejected),
        unique_additive_value_rate=None if accepted + rejected == 0 else unique / (accepted + rejected),
    )


def _semantic_row(row: ScenarioBenchmarkResult) -> dict[str, Any]:
    return {
        "scenario_id": row.scenario_id,
        "counts": row.deterministic.actual_counts.model_dump(),
        "fingerprint": row.deterministic.canonical_fingerprint,
        "artifact_ids": row.artifact_ids,
        "drift": {
            "applicable": row.drift.applicable,
            "drift_scenario_id": row.drift.drift_scenario_id,
            "finding_count": row.drift.finding_count,
            "finding_properties": row.drift.finding_properties,
        },
        "ai_status": row.ai.output_status,
        "accepted_titles": row.ai.accepted_threat_titles,
        "accepted_paths": row.ai.accepted_path_goals,
        "accepted_tests": row.ai.accepted_test_objectives,
        "rejection_codes": row.ai.rejection_codes,
        "rejected_count": row.ai.rejected_count,
    }


def _repeatability(first: list[ScenarioBenchmarkResult], second: list[ScenarioBenchmarkResult]) -> BenchmarkRepeatability:
    left = [_semantic_row(item) for item in first]
    right = [_semantic_row(item) for item in second]
    det = all(
        a["counts"] == b["counts"] and a["fingerprint"] == b["fingerprint"] and a["artifact_ids"] == b["artifact_ids"]
        for a, b in zip(left, right, strict=True)
    )
    ai = all(
        a["accepted_titles"] == b["accepted_titles"]
        and a["accepted_paths"] == b["accepted_paths"]
        and a["accepted_tests"] == b["accepted_tests"]
        and a["rejection_codes"] == b["rejection_codes"]
        and a["drift"] == b["drift"]
        for a, b in zip(left, right, strict=True)
    )
    return BenchmarkRepeatability(deterministic_repeatability=det, ai_repeatability=ai, passed=det and ai)


def _run_once() -> tuple[list[ScenarioBenchmarkResult], list[DriftScenarioResult]]:
    rows = [_scenario(scenario_id) for scenario_id in SCENARIO_IDS]
    return rows, _controls()


def run_end_to_end_benchmark() -> EndToEndBenchmarkResult:
    first_rows, controls = _run_once()
    second_rows, _second_controls = _run_once()
    repeat = _repeatability(first_rows, second_rows)
    aggregate = _aggregate(first_rows, controls)
    passed = all(item.passed for item in first_rows) and repeat.passed and aggregate.drift_control_failures == 0
    return EndToEndBenchmarkResult(
        scenario_results=first_rows,
        aggregate=aggregate,
        repeatability=repeat,
        passed=passed,
    )
