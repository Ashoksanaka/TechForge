"""Deterministic end-to-end evaluation of the project-analysis pipeline.

Baseline regression asks whether the deterministic pipeline still produces the
expected result for a known scenario. Drift evaluation asks whether the
comparator correctly identifies known intended-vs-observed mismatches.

These checks are expected-count matches and structural consistency. They are
not threat-model accuracy, vulnerability-detection accuracy, exploitability,
or precision/recall.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from app.evaluation.dataset.loader import load_architecture_text, load_scenario
from app.evaluation.kimi_run import fingerprint
from app.extraction.configuration import ConfigurationArtifact, ConfigurationInterface
from app.model.canonical import CanonicalModel
from app.model.drift import DriftFinding, DriftStatus
from app.model.enums import SecurityStatus, SourceType, ThreatStatus
from app.model.project import ProjectAnalysisResult

SCHEMA_VERSION = "project_analysis_eval_v1"
GATEWAY_SCENARIO_ID = "connected_sensor_gateway"
GATEWAY_REFERENCE_VERSION = "project_pipeline_v1"
_CONSERVATIVE_CONFIDENCE = 0.5

_HTTPS = """flowchart LR
    App[HTTPS Application]
    Internet[Internet]
    App --> Internet
"""

GATEWAY_EXPECTED_COUNTS = {
    (GATEWAY_SCENARIO_ID, GATEWAY_REFERENCE_VERSION): {
        "component_count": 6,
        "interface_count": 4,
        "data_flow_count": 8,
        "attack_surface_count": 15,
        "threat_count": 58,
        "attack_tree_count": 58,
        "security_test_count": 117,
        "validation_result_count": 117,
    }
}


class PipelineCounts(BaseModel):
    model_config = ConfigDict(extra="forbid")

    component_count: int
    interface_count: int
    data_flow_count: int
    attack_surface_count: int
    threat_count: int
    attack_tree_count: int
    security_test_count: int
    validation_result_count: int


class CountMatchResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    expected_counts: PipelineCounts | None = None
    actual_counts: PipelineCounts
    count_matches: dict[str, bool] = Field(default_factory=dict)
    baseline_match: bool
    analysis_status: str
    canonical_fingerprint: dict[str, Any] = Field(default_factory=dict)
    reference_version: str | None = None


class InvariantResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    trees_correspond_to_threats: bool
    tests_reference_valid_threats_and_targets: bool
    results_correspond_to_tests: bool
    evidence_integrity: bool
    threats_remain_candidate: bool
    no_unsupported_entity_references: bool
    passed: bool


class DriftEvalResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    drift_enabled: bool
    finding_count: int
    expected_finding_count: int
    finding_properties: list[str] = Field(default_factory=list)
    expected_properties: list[str] = Field(default_factory=list)
    evidence_valid: bool
    reasons_valid: bool
    candidate_status: bool
    conservative_confidence: bool
    no_invented_disabled: bool
    passed: bool


class RepeatabilityResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    counts_match: bool
    fingerprints_match: bool
    threat_ids_match: bool
    attack_tree_ids_match: bool
    security_test_ids_match: bool
    drift_finding_ids_match: bool
    passed: bool


class ProjectAnalysisEvaluationResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    scenario_id: str
    passed: bool
    analysis: CountMatchResult
    drift: DriftEvalResult
    invariants: InvariantResult
    deterministic_repeatability: RepeatabilityResult


@dataclass(frozen=True)
class _Case:
    scenario_id: str
    intended: str
    intended_artifact_name: str
    observed: ConfigurationArtifact | None
    expected_drift_enabled: bool
    expected_finding_count: int
    expected_properties: tuple[str, ...]
    require_gateway_counts: bool
    forbid_invented_disabled: bool = False


def _gateway_text() -> str:
    return load_architecture_text(load_scenario(GATEWAY_SCENARIO_ID))


def _matching_gateway_config() -> ConfigurationArtifact:
    return ConfigurationArtifact(
        interfaces=[
            ConfigurationInterface(id="MQTT__interface", protocol="MQTT"),
            ConfigurationInterface(id="JTAG__interface", protocol="JTAG"),
            ConfigurationInterface(id="UART__interface", protocol="UART"),
        ]
    )


def _https_http_config() -> ConfigurationArtifact:
    return ConfigurationArtifact(
        interfaces=[
            ConfigurationInterface(
                id="App__interface",
                protocol="HTTP",
                encrypted=SecurityStatus.disabled,
            )
        ]
    )


def _omitted_encryption_config() -> ConfigurationArtifact:
    return ConfigurationArtifact(
        interfaces=[ConfigurationInterface(id="App__interface", protocol="HTTPS")]
    )


def _unknown_encryption_config() -> ConfigurationArtifact:
    return ConfigurationArtifact(
        interfaces=[
            ConfigurationInterface(
                id="App__interface",
                protocol="HTTPS",
                encrypted=SecurityStatus.unknown,
            )
        ]
    )


def _unmatched_ids_config() -> ConfigurationArtifact:
    return ConfigurationArtifact(
        interfaces=[
            ConfigurationInterface(
                id="Other__interface",
                protocol="HTTP",
                encrypted=SecurityStatus.disabled,
            )
        ]
    )


def _cases() -> dict[str, _Case]:
    gateway = _gateway_text()
    artifact = load_scenario(GATEWAY_SCENARIO_ID).architecture_file
    return {
        "connected_sensor_gateway_analysis_only": _Case(
            scenario_id=GATEWAY_SCENARIO_ID,
            intended=gateway,
            intended_artifact_name=artifact,
            observed=None,
            expected_drift_enabled=False,
            expected_finding_count=0,
            expected_properties=(),
            require_gateway_counts=True,
        ),
        "connected_sensor_gateway_matching_config": _Case(
            scenario_id=GATEWAY_SCENARIO_ID,
            intended=gateway,
            intended_artifact_name=artifact,
            observed=_matching_gateway_config(),
            expected_drift_enabled=True,
            expected_finding_count=0,
            expected_properties=(),
            require_gateway_counts=True,
        ),
        "https_http_mismatch": _Case(
            scenario_id="https_http_mismatch",
            intended=_HTTPS,
            intended_artifact_name="architecture.mmd",
            observed=_https_http_config(),
            expected_drift_enabled=True,
            expected_finding_count=2,
            expected_properties=("encryption", "protocol"),
            require_gateway_counts=False,
        ),
        "https_omitted_encryption": _Case(
            scenario_id="https_omitted_encryption",
            intended=_HTTPS,
            intended_artifact_name="architecture.mmd",
            observed=_omitted_encryption_config(),
            expected_drift_enabled=True,
            expected_finding_count=0,
            expected_properties=(),
            require_gateway_counts=False,
            forbid_invented_disabled=True,
        ),
        "https_unknown_encryption": _Case(
            scenario_id="https_unknown_encryption",
            intended=_HTTPS,
            intended_artifact_name="architecture.mmd",
            observed=_unknown_encryption_config(),
            expected_drift_enabled=True,
            expected_finding_count=0,
            expected_properties=(),
            require_gateway_counts=False,
        ),
        "https_unmatched_ids": _Case(
            scenario_id="https_unmatched_ids",
            intended=_HTTPS,
            intended_artifact_name="architecture.mmd",
            observed=_unmatched_ids_config(),
            expected_drift_enabled=True,
            expected_finding_count=0,
            expected_properties=(),
            require_gateway_counts=False,
        ),
    }


def list_project_eval_cases() -> list[str]:
    return list(_cases())


def pipeline_counts(model: CanonicalModel) -> PipelineCounts:
    return PipelineCounts(
        component_count=len(model.components),
        interface_count=len(model.interfaces),
        data_flow_count=len(model.data_flows),
        attack_surface_count=len(model.attack_surfaces),
        threat_count=len(model.threats),
        attack_tree_count=len(model.attack_trees),
        security_test_count=len(model.security_tests),
        validation_result_count=len(model.test_results),
    )


def project_fingerprint(result: ProjectAnalysisResult) -> dict[str, Any]:
    body = fingerprint(result.analysis)
    body["test_result_ids"] = [item.id for item in result.analysis.test_results]
    body["drift_finding_ids"] = [item.id for item in result.drift_findings]
    body["drift_enabled"] = result.drift_enabled
    return body


def _run(case: _Case) -> ProjectAnalysisResult:
    from app.api.services.project import analyze_project

    if case.observed is None:
        return analyze_project(case.intended, intended_artifact_name=case.intended_artifact_name)
    return analyze_project(
        case.intended,
        observed_configuration=case.observed.model_copy(deep=True),
        observed_source_type=SourceType.configuration,
        intended_artifact_name=case.intended_artifact_name,
    )


def _count_match(case: _Case, model: CanonicalModel) -> CountMatchResult:
    actual = pipeline_counts(model)
    fp = fingerprint(model)
    if case.require_gateway_counts:
        expected_raw = GATEWAY_EXPECTED_COUNTS[(GATEWAY_SCENARIO_ID, GATEWAY_REFERENCE_VERSION)]
        expected = PipelineCounts(**expected_raw)
        matches = {
            name: getattr(actual, name) == getattr(expected, name) for name in expected.model_dump()
        }
        ok = all(matches.values())
        status = "expected_count_match" if ok else "count_mismatch"
        return CountMatchResult(
            expected_counts=expected,
            actual_counts=actual,
            count_matches=matches,
            baseline_match=ok,
            analysis_status=status,
            canonical_fingerprint=fp,
            reference_version=GATEWAY_REFERENCE_VERSION,
        )
    populated = (
        actual.attack_surface_count > 0
        and actual.threat_count > 0
        and actual.attack_tree_count > 0
        and actual.security_test_count > 0
        and actual.validation_result_count > 0
    )
    matches = {
        "attack_surface_count": actual.attack_surface_count > 0,
        "threat_count": actual.threat_count > 0,
        "attack_tree_count": actual.attack_tree_count > 0,
        "security_test_count": actual.security_test_count > 0,
        "validation_result_count": actual.validation_result_count > 0,
    }
    return CountMatchResult(
        expected_counts=None,
        actual_counts=actual,
        count_matches=matches,
        baseline_match=populated,
        analysis_status="populated" if populated else "empty",
        canonical_fingerprint=fp,
        reference_version=None,
    )


def _invariants(model: CanonicalModel) -> InvariantResult:
    threat_ids = {item.id for item in model.threats}
    target_ids = (
        {item.id for item in model.components}
        | {item.id for item in model.external_entities}
        | {item.id for item in model.data_stores}
    )
    surface_ids = {item.id for item in model.attack_surfaces}
    test_ids = {item.id for item in model.security_tests}
    evidence_ids = {item.id for item in model.evidence}
    tree_threats = [item.threat for item in model.attack_trees]
    trees_ok = sorted(tree_threats) == sorted(threat_ids) and len(model.attack_trees) == len(model.threats)
    tests_ok = all(item.threat in threat_ids and item.target in target_ids for item in model.security_tests)
    results_ok = {item.test for item in model.test_results} == test_ids and len(model.test_results) == len(
        model.security_tests
    )
    referenced = set()
    for surface in model.attack_surfaces:
        referenced.update(surface.evidence)
    for threat in model.threats:
        referenced.update(threat.evidence)
    for test in model.security_tests:
        referenced.update(test.evidence)
    for result in model.test_results:
        referenced.update(result.evidence)
    evidence_ok = referenced <= evidence_ids
    candidate_ok = all(item.status is ThreatStatus.candidate for item in model.threats)
    entity_ok = all(
        item.target in target_ids and (item.attack_surface is None or item.attack_surface in surface_ids)
        for item in model.threats
    )
    passed = trees_ok and tests_ok and results_ok and evidence_ok and candidate_ok and entity_ok
    return InvariantResult(
        trees_correspond_to_threats=trees_ok,
        tests_reference_valid_threats_and_targets=tests_ok,
        results_correspond_to_tests=results_ok,
        evidence_integrity=evidence_ok,
        threats_remain_candidate=candidate_ok,
        no_unsupported_entity_references=entity_ok,
        passed=passed,
    )


def _drift(case: _Case, result: ProjectAnalysisResult) -> DriftEvalResult:
    findings = result.drift_findings
    properties = [item.property_name for item in findings]
    expected = list(case.expected_properties)
    count_ok = len(findings) == case.expected_finding_count
    props_ok = sorted(properties) == sorted(expected)
    evidence_ok = all(_finding_evidence_ok(item) for item in findings) if findings else True
    reasons_ok = all(item.reason.strip() != "" for item in findings) if findings else True
    if findings:
        reasons_ok = reasons_ok and all(
            item.property_name in item.reason and item.expected in item.reason and item.observed in item.reason
            for item in findings
        )
    candidate_ok = all(item.status is DriftStatus.candidate for item in findings)
    confidence_ok = all(item.confidence <= _CONSERVATIVE_CONFIDENCE for item in findings)
    invented = False
    if case.forbid_invented_disabled:
        invented = any(
            item.property_name == "encryption" and item.observed == SecurityStatus.disabled.value
            for item in findings
        ) or any(item.property_name == "encryption" for item in findings)
    no_invented = not invented
    enabled_ok = result.drift_enabled is case.expected_drift_enabled
    passed = (
        enabled_ok
        and count_ok
        and props_ok
        and evidence_ok
        and reasons_ok
        and candidate_ok
        and confidence_ok
        and no_invented
    )
    return DriftEvalResult(
        drift_enabled=result.drift_enabled,
        finding_count=len(findings),
        expected_finding_count=case.expected_finding_count,
        finding_properties=properties,
        expected_properties=expected,
        evidence_valid=evidence_ok,
        reasons_valid=reasons_ok,
        candidate_status=candidate_ok,
        conservative_confidence=confidence_ok,
        no_invented_disabled=no_invented,
        passed=passed,
    )


def _finding_evidence_ok(item: DriftFinding) -> bool:
    return bool(item.architecture_evidence_id) and bool(item.implementation_evidence_id)


def _repeatability(case: _Case, first: ProjectAnalysisResult) -> RepeatabilityResult:
    second = _run(case)
    left = project_fingerprint(first)
    right = project_fingerprint(second)
    counts_ok = pipeline_counts(first.analysis) == pipeline_counts(second.analysis)
    fp_ok = left == right
    return RepeatabilityResult(
        counts_match=counts_ok,
        fingerprints_match=fp_ok,
        threat_ids_match=left["threat_ids"] == right["threat_ids"],
        attack_tree_ids_match=left["attack_tree_ids"] == right["attack_tree_ids"],
        security_test_ids_match=left["security_test_ids"] == right["security_test_ids"],
        drift_finding_ids_match=left["drift_finding_ids"] == right["drift_finding_ids"],
        passed=counts_ok and fp_ok,
    )


def evaluate_project_scenario(case_id: str) -> ProjectAnalysisEvaluationResult:
    cases = _cases()
    if case_id not in cases:
        known = ", ".join(sorted(cases))
        raise KeyError(f"Unknown project evaluation case {case_id!r}. Known: {known}")
    case = cases[case_id]
    result = _run(case)
    analysis = _count_match(case, result.analysis)
    invariants = _invariants(result.analysis)
    drift = _drift(case, result)
    repeat = _repeatability(case, result)
    passed = analysis.baseline_match and invariants.passed and drift.passed and repeat.passed
    return ProjectAnalysisEvaluationResult(
        scenario_id=case.scenario_id,
        passed=passed,
        analysis=analysis,
        drift=drift,
        invariants=invariants,
        deterministic_repeatability=repeat,
    )
