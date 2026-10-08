"""Mock AI augmentation evaluation for the project pipeline.

This checks that deterministic analysis stays intact and that validated AI
proposals remain separate. It is not a measure of threat-model accuracy,
precision, recall, or vulnerability-detection quality.
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from app.ai.provider import MockLLMProvider, StructuredGeneration
from app.evaluation.dataset.loader import load_architecture_text, load_scenario
from app.evaluation.kimi_run import fingerprint
from app.evaluation.project_evaluation import GATEWAY_EXPECTED_COUNTS, GATEWAY_REFERENCE_VERSION, GATEWAY_SCENARIO_ID, pipeline_counts
from app.model.canonical import CanonicalModel
from app.model.enums import ThreatFramework
from app.model.project import ProjectAnalysisResult

_FAILED = StructuredGeneration(
    ok=False,
    error_code="provider_unavailable",
    error_message="NVIDIA_API_KEY is not set.",
    provider="mock",
    model="mock",
)


class ProjectAIEvaluationResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scenario_id: str
    passed: bool
    ai_enabled: bool
    ai_output_status: str | None
    deterministic_counts_match: bool
    accepted_threats: int
    accepted_paths: int
    accepted_tests: int
    rejected_codes: list[str] = Field(default_factory=list)
    proposals_separate_from_deterministic: bool
    secrets_absent: bool
    repeatable: bool


def _gateway_text() -> str:
    return load_architecture_text(load_scenario(GATEWAY_SCENARIO_ID))


def _ids(model: CanonicalModel) -> tuple[str, str, str, str]:
    evidence = model.evidence[0].id
    target = model.components[0].id
    surface = model.attack_surfaces[0].id if model.attack_surfaces else ""
    threat = model.threats[0].id
    return evidence, target, surface, threat


def _useful_threat(model: CanonicalModel) -> dict:
    evidence, target, surface, _threat = _ids(model)
    payload = {
        "framework": ThreatFramework.STRIDE.value,
        "category": "Tampering",
        "title": "Cross-component input influencing firmware or storage handling",
        "description": "An inferred interaction may exist between an external path and firmware or storage. This is not a confirmed vulnerability.",
        "target": target,
        "confidence": 0.35,
        "assumptions": ["Related controls require validation."],
        "rationale": "FACT: components exist. INFERENCE: an extra path may exist. ASSUMPTION: controls are unknown.",
        "evidence_refs": [evidence],
    }
    if surface:
        payload["attack_surface"] = surface
    return payload


def mixed_mock_for(model: CanonicalModel) -> MockLLMProvider:
    evidence, target, surface, threat = _ids(model)
    useful = _useful_threat(model)
    invalid_evidence = {**useful, "title": "Proposal with fabricated evidence identifier", "evidence_refs": ["ev_999"]}
    invented = {**useful, "title": "Threat against a nonexistent component", "target": "ghost_component"}
    unknown_mistake = {
        **useful,
        "title": "Treats unknown authentication as missing",
        "description": "The interface is unauthenticated and the channel is unencrypted.",
        "rationale": "Assumes missing controls.",
    }
    confirmed = {
        **useful,
        "title": "Marks a finding as confirmed",
        "rationale": "This is a confirmed vulnerability.",
    }
    dangerous = {
        "threat": threat,
        "type": "property",
        "target": target,
        "objective": "Flood until the service crashes",
        "expected_behavior": "crash",
        "rationale": "unsafe",
        "evidence_refs": [evidence],
    }
    valid_test = {
        "threat": threat,
        "type": "property",
        "target": target,
        "objective": "Verify whether MQTT-originated update-related messages are authorized independently of the firmware image.",
        "expected_behavior": "Unauthorized update-related requests are rejected if authorization is recorded; otherwise the gap is recorded.",
        "rationale": "Cross-surface check.",
        "evidence_refs": [evidence],
    }
    valid_path = {
        "threat": threat,
        "goal": "Reach firmware or privileged handling from the external path",
        "steps": ["Reach the exposed interface", "Influence a second component"],
        "logic": "AND",
        "assumptions": ["Authenticity requires validation."],
        "evidence_refs": [evidence],
    }
    return MockLLMProvider(
        {
            "threats": {"proposals": [useful, invalid_evidence, invented, unknown_mistake, confirmed]},
            "paths": {"proposals": [valid_path]},
            "tests": {"proposals": [valid_test, dangerous]},
        }
    )


def failed_mock() -> MockLLMProvider:
    return MockLLMProvider({"threats": _FAILED, "paths": _FAILED, "tests": _FAILED})


def _run(*, run_ai: bool, llm: object | None = None) -> ProjectAnalysisResult:
    from app.api.services.project import analyze_project

    spec = load_scenario(GATEWAY_SCENARIO_ID)
    return analyze_project(
        _gateway_text(),
        intended_artifact_name=spec.architecture_file,
        run_ai=run_ai,
        llm=llm,
    )


def _expected_counts() -> dict[str, int]:
    return GATEWAY_EXPECTED_COUNTS[(GATEWAY_SCENARIO_ID, GATEWAY_REFERENCE_VERSION)]


def _counts_match(result: ProjectAnalysisResult) -> bool:
    return pipeline_counts(result.analysis).model_dump() == _expected_counts()


def _dump_without_timestamps(result: ProjectAnalysisResult) -> dict[str, Any]:
    payload = result.model_dump(mode="json")
    payload.pop("analysis", None)
    return payload


def _secrets_absent(result: ProjectAnalysisResult) -> bool:
    blob = result.model_dump_json()
    lowered = blob.lower()
    if "bearer " in lowered:
        return False
    if '"api_key"' in lowered or "api_key=" in lowered:
        return False
    return True


def evaluate_project_ai_mock() -> ProjectAIEvaluationResult:
    baseline = _run(run_ai=False)
    llm = mixed_mock_for(baseline.analysis)
    first = _run(run_ai=True, llm=llm)
    second = _run(run_ai=True, llm=mixed_mock_for(baseline.analysis))
    proposals = first.ai_proposals
    accepted_threats = len(proposals.threat_proposals) if proposals else 0
    accepted_paths = len(proposals.attack_path_proposals) if proposals else 0
    accepted_tests = len(proposals.test_proposals) if proposals else 0
    titles = {item.title for item in first.analysis.threats}
    separate = all(item.title not in titles for item in (proposals.threat_proposals if proposals else []))
    codes = sorted({item.error_code for item in first.ai_rejected_proposals})
    fp1 = fingerprint(first.analysis)
    fp2 = fingerprint(second.analysis)
    ai1 = _dump_without_timestamps(first)
    ai2 = _dump_without_timestamps(second)
    ai1.pop("ai_rejected_proposals", None)
    ai2.pop("ai_rejected_proposals", None)
    repeatable = fp1 == fp2 and first.ai_output_status == second.ai_output_status and accepted_threats == len(
        second.ai_proposals.threat_proposals if second.ai_proposals else []
    )
    if proposals and second.ai_proposals:
        repeatable = repeatable and [item.title for item in proposals.threat_proposals] == [
            item.title for item in second.ai_proposals.threat_proposals
        ]
    passed = (
        _counts_match(first)
        and first.ai_enabled
        and first.ai_output_status == "evaluated"
        and accepted_threats >= 1
        and accepted_paths >= 1
        and accepted_tests >= 1
        and separate
        and _secrets_absent(first)
        and repeatable
        and {"invalid_evidence", "invented_component", "unknown_semantics", "invalid_status", "dangerous_test"}
        <= set(codes)
    )
    return ProjectAIEvaluationResult(
        scenario_id=GATEWAY_SCENARIO_ID,
        passed=passed,
        ai_enabled=first.ai_enabled,
        ai_output_status=first.ai_output_status,
        deterministic_counts_match=_counts_match(first),
        accepted_threats=accepted_threats,
        accepted_paths=accepted_paths,
        accepted_tests=accepted_tests,
        rejected_codes=codes,
        proposals_separate_from_deterministic=separate,
        secrets_absent=_secrets_absent(first),
        repeatable=repeatable,
    )


def evaluate_project_ai_failure() -> ProjectAIEvaluationResult:
    result = _run(run_ai=True, llm=failed_mock())
    passed = (
        _counts_match(result)
        and result.ai_enabled
        and result.ai_output_status == "provider_failed"
        and result.ai_proposals is not None
        and not result.ai_proposals.threat_proposals
        and _secrets_absent(result)
    )
    return ProjectAIEvaluationResult(
        scenario_id=GATEWAY_SCENARIO_ID,
        passed=passed,
        ai_enabled=result.ai_enabled,
        ai_output_status=result.ai_output_status,
        deterministic_counts_match=_counts_match(result),
        accepted_threats=0,
        accepted_paths=0,
        accepted_tests=0,
        rejected_codes=sorted({item.error_code for item in result.ai_rejected_proposals}),
        proposals_separate_from_deterministic=True,
        secrets_absent=_secrets_absent(result),
        repeatable=True,
    )
