"""Controlled live-LLM pilot for three scenarios and two TROPIC arms.

Uses the existing Gemini provider, pacing, validator, and ground-truth matcher.
This is not a quality winner, not LLM superiority, and not executed by pytest.
"""

from __future__ import annotations

import json
import re
import sys
import time
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from app.ai.gemini import GeminiConfig
from app.ai.provider import GeminiProvider, LLMProvider, MockLLMProvider, StructuredGeneration
from app.ai.schemas import AIThreatProposal, utc_now
from app.api.services.project import analyze_project
from app.evaluation.ai_ground_truth_evaluation import ScenarioGroundTruthEval, evaluate_threat_proposals
from app.evaluation.dataset.expected import SCENARIOS
from app.evaluation.dataset.loader import load_architecture_text
from app.evaluation.kimi_run import fingerprint, sanitize
from app.evaluation.pacing import PacedLLMProvider, request_interval_seconds
from app.evaluation.project_evaluation import GATEWAY_EXPECTED_COUNTS, GATEWAY_REFERENCE_VERSION, pipeline_counts
from app.evaluation.tropic_ai_impact_evaluation import FORBIDDEN_CONTEXT_IDS, GATEWAY_AI_CONTEXT_RECORD_IDS
from app.evaluation.tropic_applicability_evaluation import evaluate_tropic_applicability_scenario
from app.evaluation.tropic_context_evaluation import evaluate_tropic_ai_context_scenario
from app.evaluation.tropic_retrieval_evaluation import GATEWAY_CURRENT_RECORD_IDS, evaluate_tropic_retrieval_scenario
from app.model.canonical import CanonicalModel
from app.model.project import ProjectAIProposals, ProjectAnalysisResult

SCHEMA_VERSION = "live_llm_pilot_v1"
PILOT_SCENARIOS = ("connected_sensor_gateway", "firmware_update", "debug_interfaces")
GATEWAY_SCENARIO_ID = "connected_sensor_gateway"
ArmName = Literal["control", "tropic"]
ExperimentStatus = Literal["completed", "partially_completed", "provider_failed", "configuration_failed"]
ProviderFailureClass = Literal[
    "provider_unavailable",
    "rate_limited",
    "timeout",
    "model_unavailable",
    "invalid_response",
    "schema_failure",
    "unknown_provider_error",
]
_TROPIC_PREFIXES = ("physical:", "software:", "fido:")
_HTTP_RE = re.compile(r"HTTP\s+(\d{3})", re.IGNORECASE)
_SECRET_KEYS = {
    "api_key",
    "authorization",
    "nvidia_api_key",
    "gemini_api_key",
    "x_goog_api_key",
    "x-goog-api-key",
}


class RecordingLLMProvider:
    """Records generate_structured calls without changing inner provider behavior."""

    def __init__(self, inner: LLMProvider) -> None:
        self.inner = inner
        self.config = getattr(inner, "config", None)
        self.records: list[RequestRecord] = []

    def generate_structured(self, system: str, user: str, task: str) -> StructuredGeneration:
        started_at = utc_now()
        wall = time.perf_counter()
        result = self.inner.generate_structured(system, user, task)
        elapsed = result.elapsed_ms if result.elapsed_ms is not None else int((time.perf_counter() - wall) * 1000)
        http_status = result.http_status
        if http_status is None and result.error_message:
            match = _HTTP_RE.search(result.error_message)
            if match:
                http_status = int(match.group(1))
        if result.ok and http_status is None:
            http_status = None
        classification = None if result.ok else _classify_provider_error(result.error_code, result.error_message, http_status)
        self.records.append(
            RequestRecord(
                stage=str(task),
                started_at=started_at.isoformat(),
                elapsed_ms=elapsed,
                http_status=http_status,
                success=result.ok,
                provider_error_code=_sanitize_text(result.error_code),
                provider_error_message=_sanitize_text(result.error_message),
                failure_class=classification,
            )
        )
        return result


class RequestRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    stage: str
    started_at: str
    elapsed_ms: int
    http_status: int | None = None
    success: bool
    provider_error_code: str | None = None
    provider_error_message: str | None = None
    failure_class: ProviderFailureClass | None = None


class ProposalSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str
    target: str
    attack_surface: str | None = None
    knowledge_refs: list[str] = Field(default_factory=list)
    evidence_refs: list[str] = Field(default_factory=list)
    sanitized: dict[str, Any] = Field(default_factory=dict)


class TropicContextSnapshot(BaseModel):
    model_config = ConfigDict(extra="forbid")

    candidate_count: int = 0
    applicable_count: int = 0
    direct_count: int = 0
    conditional_count: int = 0
    not_relevant_count: int = 0
    unresolved_count: int = 0
    context_record_ids: list[str] = Field(default_factory=list)
    leakage_count: int = 0
    enabled: bool = False


class GroundTruthSlice(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = "ai_threat_ground_truth_eval_v1"
    evaluated: bool
    true_positive_count: int | None = None
    false_positive_count: int | None = None
    not_evaluable_count: int | None = None
    unmatched_reference_ids: list[str] = Field(default_factory=list)
    matched_reference_ids: list[str] = Field(default_factory=list)
    candidate_precision: float | None = None
    candidate_recall: float | None = None
    candidate_f1: float | None = None
    classifications: list[str] = Field(default_factory=list)
    replay_repeatable: bool | None = None


class LiveArmResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scenario_id: str
    arm: ArmName
    provider: str
    model: str
    prompt_version: str | None = None
    started_at: str
    completed_at: str
    duration_ms: int
    request_count: int
    request_results: list[RequestRecord] = Field(default_factory=list)
    ai_output_status: str | None = None
    accepted_threat_count: int = 0
    accepted_path_count: int = 0
    accepted_test_count: int = 0
    rejected_count: int = 0
    rejection_codes: list[str] = Field(default_factory=list)
    proposal_summaries: list[ProposalSummary] = Field(default_factory=list)
    evidence_ref_violations: int = 0
    knowledge_ref_violations: int = 0
    tropic_context: TropicContextSnapshot
    ground_truth: GroundTruthSlice
    deterministic_fingerprint: dict[str, Any] = Field(default_factory=dict)
    canonical_model_fingerprint: dict[str, Any] = Field(default_factory=dict)
    invariant: bool = False
    tropic_ids_in_evidence: bool = False
    knowledge_outside_context: bool = False
    skipped: bool = False
    skip_reason: str | None = None


class ArmComparison(BaseModel):
    model_config = ConfigDict(extra="forbid")

    quality_comparable: bool
    availability_difference: bool
    common_titles: list[str] = Field(default_factory=list)
    control_only_titles: list[str] = Field(default_factory=list)
    tropic_only_titles: list[str] = Field(default_factory=list)
    knowledge_associated_titles: list[str] = Field(default_factory=list)
    invalid_knowledge_reference_rejections: int = 0


class LiveScenarioResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scenario_id: str
    tropic_context: TropicContextSnapshot
    control: LiveArmResult
    tropic: LiveArmResult
    comparison: ArmComparison
    invariant: bool


class LiveLlmPilot(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    experiment_status: ExperimentStatus
    provider: str = "gemini"
    model: str
    request_interval_seconds: float
    scenario_ids: list[str] = Field(default_factory=list)
    scenarios: list[LiveScenarioResult] = Field(default_factory=list)
    gateway_context_ok: bool = False
    gateway_counts_ok: bool = False
    fido_dma_excluded: bool = False
    invariants_ok: bool = False
    declared_winner: bool = False
    notes: list[str] = Field(default_factory=list)


def _sanitize_text(value: str | None) -> str | None:
    if value is None:
        return None
    text = str(value)
    lowered = text.lower()
    for marker in ("bearer ", "x-goog-api-key", "gemini_api_key", "nvidia_api_key"):
        if marker in lowered:
            return "[redacted]"
    return text[:500]


def _classify_provider_error(code: str | None, message: str | None, http_status: int | None) -> ProviderFailureClass:
    status = http_status
    if status is None and message:
        match = _HTTP_RE.search(message)
        if match:
            status = int(match.group(1))
    if status == 429:
        return "rate_limited"
    if status in {404, 503}:
        return "model_unavailable"
    if code in {"provider_unavailable", "authentication_error"}:
        return "provider_unavailable"
    if code == "timeout":
        return "timeout"
    if code in {"invalid_json", "empty_response"}:
        return "invalid_response"
    if code == "schema_validation_failure":
        return "schema_failure"
    return "unknown_provider_error"


def _pipeline_fingerprint(model: CanonicalModel) -> dict[str, Any]:
    body = fingerprint(model)
    body["validation_result_ids"] = [item.id for item in model.test_results]
    return body


def _offline_tropic(scenario_id: str) -> TropicContextSnapshot:
    retrieval = evaluate_tropic_retrieval_scenario(scenario_id)
    applicability = evaluate_tropic_applicability_scenario(scenario_id)
    context = evaluate_tropic_ai_context_scenario(scenario_id)
    return TropicContextSnapshot(
        candidate_count=retrieval.retrieved_records,
        applicable_count=context.ai_context_count,
        direct_count=applicability.applicable_direct_count,
        conditional_count=applicability.applicable_conditional_count,
        not_relevant_count=applicability.filtered_not_relevant_count,
        unresolved_count=applicability.unresolved_count,
        context_record_ids=list(context.ai_context_record_ids),
        leakage_count=context.not_relevant_leakage_count,
        enabled=True,
    )


def _empty_tropic() -> TropicContextSnapshot:
    return TropicContextSnapshot()


def _summaries(proposals: ProjectAIProposals) -> list[ProposalSummary]:
    rows: list[ProposalSummary] = []
    for item in proposals.threat_proposals:
        payload = sanitize(item.model_dump(mode="json"))
        rows.append(
            ProposalSummary(
                title=item.title,
                target=item.target,
                attack_surface=item.attack_surface,
                knowledge_refs=list(item.knowledge_refs),
                evidence_refs=list(item.evidence_refs),
                sanitized=payload if isinstance(payload, dict) else {},
            )
        )
    return rows


def _gt_from_eval(gt: ScenarioGroundTruthEval, replay_ok: bool | None) -> GroundTruthSlice:
    matched = sorted({item.matched_reference_id for item in gt.matches if item.matched_reference_id})
    return GroundTruthSlice(
        evaluated=True,
        true_positive_count=gt.true_positive_count,
        false_positive_count=gt.false_positive_count,
        not_evaluable_count=gt.not_evaluable_proposal_count,
        unmatched_reference_ids=list(gt.unmatched_reference_ids),
        matched_reference_ids=matched,
        candidate_precision=gt.candidate_precision,
        candidate_recall=gt.candidate_recall,
        candidate_f1=gt.candidate_f1,
        classifications=[item.classification for item in gt.matches],
        replay_repeatable=replay_ok,
    )


def _unevaluated_gt() -> GroundTruthSlice:
    return GroundTruthSlice(evaluated=False)


def _replay_gt(scenario_id: str, summaries: list[ProposalSummary], original: ScenarioGroundTruthEval) -> bool:
    reconstructed: list[AIThreatProposal] = []
    for item in summaries:
        try:
            reconstructed.append(AIThreatProposal.model_validate(item.sanitized))
        except Exception:
            return False
    replay = evaluate_threat_proposals(scenario_id, reconstructed)
    return (
        replay.true_positive_count == original.true_positive_count
        and replay.false_positive_count == original.false_positive_count
        and replay.not_evaluable_proposal_count == original.not_evaluable_proposal_count
        and [item.classification for item in replay.matches] == [item.classification for item in original.matches]
    )


def _arm_tropic_view(result: ProjectAnalysisResult, offline: TropicContextSnapshot, enabled: bool) -> TropicContextSnapshot:
    view = result.tropic_knowledge
    if not enabled:
        return TropicContextSnapshot(enabled=False)
    return TropicContextSnapshot(
        candidate_count=view.candidate_count,
        applicable_count=view.applicable_count,
        direct_count=view.direct_count,
        conditional_count=view.conditional_count,
        not_relevant_count=view.excluded_not_relevant_count,
        unresolved_count=view.unresolved_count,
        context_record_ids=list(view.context_record_ids),
        leakage_count=offline.leakage_count,
        enabled=True,
    )


def _run_arm(
    scenario_id: str,
    arm: ArmName,
    text: str,
    name: str,
    before_fp: dict[str, Any],
    llm: LLMProvider,
    recorder: RecordingLLMProvider,
    tropic_offline: TropicContextSnapshot,
    *,
    skip: bool,
    skip_reason: str | None,
    provider_name: str,
    model_name: str,
) -> LiveArmResult:
    started_at = utc_now()
    if skip:
        completed = utc_now()
        return LiveArmResult(
            scenario_id=scenario_id,
            arm=arm,
            provider=provider_name,
            model=model_name,
            started_at=started_at.isoformat(),
            completed_at=completed.isoformat(),
            duration_ms=0,
            request_count=0,
            tropic_context=_empty_tropic() if arm == "control" else tropic_offline,
            ground_truth=_unevaluated_gt(),
            deterministic_fingerprint=before_fp,
            canonical_model_fingerprint=before_fp,
            invariant=True,
            skipped=True,
            skip_reason=skip_reason,
        )
    offset = len(recorder.records)
    use_tropic = arm == "tropic"
    result = analyze_project(
        text,
        intended_artifact_name=name,
        run_ai=True,
        llm=llm,
        use_tropic_knowledge=use_tropic,
    )
    completed = utc_now()
    after_fp = _pipeline_fingerprint(result.analysis)
    proposals = result.ai_proposals or ProjectAIProposals()
    summaries = _summaries(proposals)
    records = recorder.records[offset:]
    tropic_ctx = _arm_tropic_view(result, tropic_offline, use_tropic)
    evidence_codes = sum(1 for item in result.ai_rejected_proposals if item.error_code == "invalid_evidence")
    knowledge_codes = sum(1 for item in result.ai_rejected_proposals if item.error_code == "invalid_knowledge_ref")
    tropic_in_evidence = any(
        any(ref.startswith(_TROPIC_PREFIXES) for ref in item.evidence_refs) for item in proposals.threat_proposals
    )
    context = set(tropic_ctx.context_record_ids)
    outside = any(item.knowledge_refs and any(ref not in context for ref in item.knowledge_refs) for item in proposals.threat_proposals)
    status = result.ai_output_status
    gt_slice = _unevaluated_gt()
    if status and status != "provider_failed":
        scored = evaluate_threat_proposals(scenario_id, list(proposals.threat_proposals))
        replay_ok = _replay_gt(scenario_id, summaries, scored)
        gt_slice = _gt_from_eval(scored, replay_ok)
    prompt_version = None
    if result.ai_proposals is not None:
        prompt_version = "THREAT_REASONING_PROMPT_V2" if use_tropic else "THREAT_REASONING_PROMPT_V1"
    return LiveArmResult(
        scenario_id=scenario_id,
        arm=arm,
        provider=provider_name,
        model=model_name,
        prompt_version=prompt_version,
        started_at=started_at.isoformat(),
        completed_at=completed.isoformat(),
        duration_ms=int((completed - started_at).total_seconds() * 1000),
        request_count=len(records),
        request_results=records,
        ai_output_status=status,
        accepted_threat_count=len(proposals.threat_proposals),
        accepted_path_count=len(proposals.attack_path_proposals),
        accepted_test_count=len(proposals.test_proposals),
        rejected_count=len(result.ai_rejected_proposals),
        rejection_codes=sorted({item.error_code for item in result.ai_rejected_proposals}),
        proposal_summaries=summaries,
        evidence_ref_violations=evidence_codes,
        knowledge_ref_violations=knowledge_codes,
        tropic_context=tropic_ctx,
        ground_truth=gt_slice,
        deterministic_fingerprint=before_fp,
        canonical_model_fingerprint=after_fp,
        invariant=after_fp == before_fp,
        tropic_ids_in_evidence=tropic_in_evidence,
        knowledge_outside_context=outside,
    )


def _compare(control: LiveArmResult, tropic: LiveArmResult) -> ArmComparison:
    control_failed = control.ai_output_status == "provider_failed" or control.skipped
    tropic_failed = tropic.ai_output_status == "provider_failed" or tropic.skipped
    availability_difference = control_failed != tropic_failed
    quality_comparable = (not control_failed) and (not tropic_failed) and control.ground_truth.evaluated and tropic.ground_truth.evaluated
    control_titles = {item.title for item in control.proposal_summaries}
    tropic_titles = {item.title for item in tropic.proposal_summaries}
    knowledge_titles = [item.title for item in tropic.proposal_summaries if item.knowledge_refs]
    return ArmComparison(
        quality_comparable=quality_comparable,
        availability_difference=availability_difference,
        common_titles=sorted(control_titles & tropic_titles),
        control_only_titles=sorted(control_titles - tropic_titles),
        tropic_only_titles=sorted(tropic_titles - control_titles),
        knowledge_associated_titles=knowledge_titles,
        invalid_knowledge_reference_rejections=tropic.knowledge_ref_violations + control.knowledge_ref_violations,
    )


def _experiment_status(rows: list[LiveScenarioResult], configured: bool) -> ExperimentStatus:
    if not configured:
        return "configuration_failed"
    arms = [item.control for item in rows] + [item.tropic for item in rows]
    failed = [item for item in arms if item.ai_output_status == "provider_failed" or item.skipped]
    succeeded = [item for item in arms if item.ai_output_status and item.ai_output_status != "provider_failed"]
    if len(succeeded) == 6:
        return "completed"
    if succeeded and failed:
        return "partially_completed"
    return "provider_failed"


def _prepare_llm(provider: LLMProvider | None, interval: float) -> tuple[LLMProvider | None, RecordingLLMProvider | None, bool, str | None, str, str]:
    config = GeminiConfig.from_env()
    model_name = config.model
    if provider is None:
        bundled = live_provider()
        if bundled is None:
            return None, None, True, "GEMINI_API_KEY is not set", "gemini", model_name
        chosen, recorder, live_config = bundled
        return chosen, recorder, False, None, "gemini", live_config.model
    if isinstance(provider, RecordingLLMProvider):
        recorder = provider
        chosen: LLMProvider = PacedLLMProvider(recorder, interval=interval)
    elif isinstance(provider, PacedLLMProvider):
        chosen = provider
        inner = provider.inner
        recorder = inner if isinstance(inner, RecordingLLMProvider) else RecordingLLMProvider(inner)
        if recorder is not inner:
            chosen = PacedLLMProvider(recorder, interval=provider.interval, sleeper=provider._sleeper, clock=provider._clock)
    else:
        recorder = RecordingLLMProvider(provider)
        chosen = PacedLLMProvider(recorder, interval=interval)
    model_attr = getattr(getattr(provider, "config", None), "model", None) or "mock"
    inner = getattr(provider, "inner", None)
    if isinstance(provider, GeminiProvider):
        provider_name = "gemini"
        model_attr = provider.config.model
    elif isinstance(inner, GeminiProvider):
        provider_name = "gemini"
        model_attr = inner.config.model
    else:
        provider_name = "mock"
        model_attr = str(model_attr)
    return chosen, recorder, False, None, provider_name, str(model_attr)


def live_provider() -> tuple[LLMProvider, RecordingLLMProvider, GeminiConfig] | None:
    config = GeminiConfig.from_env()
    if not config.api_key:
        return None
    recorder = RecordingLLMProvider(GeminiProvider(config))
    return PacedLLMProvider(recorder), recorder, config


def run_live_llm_pilot(
    provider: LLMProvider | None = None,
    *,
    write_files: bool = False,
    output_dir: Path | None = None,
) -> LiveLlmPilot:
    interval = request_interval_seconds()
    chosen, recorder, skip, skip_reason, provider_name, model_name = _prepare_llm(provider, interval)
    notes = [
        "Live pilot observations only. Provider availability is not AI quality.",
        "Ground-truth matches are candidate concepts, not confirmed vulnerabilities.",
        "TROPIC context is not architecture evidence. This report does not rank models.",
    ]
    if skip:
        active_recorder = RecordingLLMProvider(MockLLMProvider())
        llm: LLMProvider = active_recorder
    else:
        if chosen is None or recorder is None:
            raise RuntimeError("live provider missing after configuration")
        active_recorder = recorder
        llm = chosen
    scenarios: list[LiveScenarioResult] = []
    for scenario_id in PILOT_SCENARIOS:
        spec = SCENARIOS[scenario_id]
        text = load_architecture_text(spec)
        name = spec.architecture_file
        baseline = analyze_project(text, intended_artifact_name=name, run_ai=False)
        before_fp = _pipeline_fingerprint(baseline.analysis)
        tropic_offline = _offline_tropic(scenario_id)
        control = _run_arm(
            scenario_id,
            "control",
            text,
            name,
            before_fp,
            llm,
            active_recorder,
            tropic_offline,
            skip=skip,
            skip_reason=skip_reason,
            provider_name=provider_name,
            model_name=model_name,
        )
        tropic = _run_arm(
            scenario_id,
            "tropic",
            text,
            name,
            before_fp,
            llm,
            active_recorder,
            tropic_offline,
            skip=skip,
            skip_reason=skip_reason,
            provider_name=provider_name,
            model_name=model_name,
        )
        scenarios.append(
            LiveScenarioResult(
                scenario_id=scenario_id,
                tropic_context=tropic_offline,
                control=control,
                tropic=tropic,
                comparison=_compare(control, tropic),
                invariant=control.invariant and tropic.invariant,
            )
        )
    gateway = next(item for item in scenarios if item.scenario_id == GATEWAY_SCENARIO_ID)
    spec = SCENARIOS[GATEWAY_SCENARIO_ID]
    baseline = analyze_project(
        load_architecture_text(spec),
        intended_artifact_name=spec.architecture_file,
        run_ai=False,
    )
    counts = pipeline_counts(baseline.analysis).model_dump()
    gateway_counts_ok = counts == GATEWAY_EXPECTED_COUNTS[(GATEWAY_SCENARIO_ID, GATEWAY_REFERENCE_VERSION)]
    ctx = gateway.tropic_context
    gateway_context_ok = (
        ctx.candidate_count == 12
        and ctx.applicable_count == 7
        and ctx.direct_count == 4
        and ctx.conditional_count == 3
        and ctx.not_relevant_count == 5
        and ctx.context_record_ids == GATEWAY_AI_CONTEXT_RECORD_IDS
        and ctx.leakage_count == 0
        and evaluate_tropic_retrieval_scenario(GATEWAY_SCENARIO_ID).retrieved_record_ids == GATEWAY_CURRENT_RECORD_IDS
    )
    fido_dma = not (set(FORBIDDEN_CONTEXT_IDS) & set(ctx.context_record_ids)) and not any(
        item.startswith("fido:") for item in ctx.context_record_ids
    )
    if skip:
        notes.append("Pilot skipped live calls because the Gemini API key is unavailable.")
    report = LiveLlmPilot(
        experiment_status=_experiment_status(scenarios, configured=not skip),
        provider=provider_name,
        model=model_name,
        request_interval_seconds=interval,
        scenario_ids=list(PILOT_SCENARIOS),
        scenarios=scenarios,
        gateway_context_ok=gateway_context_ok,
        gateway_counts_ok=gateway_counts_ok,
        fido_dma_excluded=fido_dma,
        invariants_ok=all(item.invariant for item in scenarios),
        declared_winner=False,
        notes=notes,
    )
    if write_files:
        write_artifacts(report, output_dir or default_results_dir())
    return report


def default_results_dir() -> Path:
    return Path(__file__).resolve().parents[3] / "experiments" / "results"


def format_live_llm_pilot_summary(report: LiveLlmPilot) -> str:
    lines = [
        "# Live LLM pilot summary",
        "",
        "This is a controlled observation of live Gemini proposals through the existing validator and reviewed ground-truth slice.",
        "It is not accuracy, not a winner, and not proof that TROPIC improves threat detection.",
        "Provider availability is reported separately from AI output validity and from ground-truth evaluation.",
        "",
        f"schema={report.schema_version} status={report.experiment_status} provider={report.provider} model={report.model}",
        f"interval_s={report.request_interval_seconds} winner={report.declared_winner}",
        f"gateway_counts_ok={report.gateway_counts_ok} gateway_context_ok={report.gateway_context_ok} fido_dma_excluded={report.fido_dma_excluded} invariants_ok={report.invariants_ok}",
        "",
        "## Scenarios",
    ]
    for item in report.scenarios:
        lines.append(f"### {item.scenario_id}")
        ctx = item.tropic_context
        lines.append(
            f"TROPIC context: candidates={ctx.candidate_count} applicable={ctx.applicable_count} "
            f"direct={ctx.direct_count} conditional={ctx.conditional_count} not_relevant={ctx.not_relevant_count} "
            f"unresolved={ctx.unresolved_count} leakage={ctx.leakage_count}"
        )
        for arm in (item.control, item.tropic):
            gt = arm.ground_truth
            gt_text = "not_evaluated"
            if gt.evaluated:
                gt_text = f"TP/FP/NE={gt.true_positive_count}/{gt.false_positive_count}/{gt.not_evaluable_count} P/R/F1={gt.candidate_precision}/{gt.candidate_recall}/{gt.candidate_f1}"
            lines.append(
                f"- {arm.arm}: status={arm.ai_output_status} skipped={arm.skipped} requests={arm.request_count} "
                f"accepted_threats={arm.accepted_threat_count} rejected={arm.rejected_count} duration_ms={arm.duration_ms} "
                f"invariant={arm.invariant} {gt_text}"
            )
        cmp = item.comparison
        lines.append(
            f"comparison: quality_comparable={cmp.quality_comparable} availability_difference={cmp.availability_difference} "
            f"common={len(cmp.common_titles)} control_only={len(cmp.control_only_titles)} tropic_only={len(cmp.tropic_only_titles)}"
        )
        if cmp.availability_difference:
            lines.append("Quality metrics are not compared across arms because provider availability differed.")
        lines.append("")
    lines.extend(["## Notes", ""])
    lines.extend(f"- {note}" for note in report.notes)
    lines.append("- Generated tests were not executed against hardware, networks, or devices.")
    return "\n".join(lines) + "\n"


def _redact(value: Any) -> Any:
    cleaned = sanitize(value)
    if isinstance(cleaned, dict):
        return {key: _redact(item) for key, item in cleaned.items() if str(key).lower().replace("-", "_") not in _SECRET_KEYS}
    if isinstance(cleaned, list):
        return [_redact(item) for item in cleaned]
    return cleaned


def write_artifacts(report: LiveLlmPilot, directory: Path) -> tuple[Path, Path]:
    directory.mkdir(parents=True, exist_ok=True)
    stamp = utc_now().strftime("%Y%m%dT%H%M%SZ")
    json_path = directory / f"live_llm_pilot_{stamp}.json"
    md_path = directory / f"live_llm_pilot_{stamp}_summary.md"
    if json_path.exists() or md_path.exists():
        stamp = utc_now().strftime("%Y%m%dT%H%M%S%fZ")
        json_path = directory / f"live_llm_pilot_{stamp}.json"
        md_path = directory / f"live_llm_pilot_{stamp}_summary.md"
    payload = _redact(report.model_dump(mode="json"))
    json_path.write_text(json.dumps(payload, indent=2))
    md_path.write_text(format_live_llm_pilot_summary(report))
    return json_path, md_path


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    out_dir = Path(args[0]) if args else default_results_dir()
    report = run_live_llm_pilot(write_files=True, output_dir=out_dir)
    print(
        f"status={report.experiment_status} provider={report.provider} model={report.model} "
        f"scenarios={len(report.scenarios)} winner={report.declared_winner}"
    )
    return 0 if report.experiment_status != "configuration_failed" else 2


if __name__ == "__main__":
    raise SystemExit(main())
