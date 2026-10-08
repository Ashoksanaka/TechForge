"""Project-level opt-in TROPIC AI context integration evaluation.

Proves the project analyze path receives filtered TROPIC context. This is not
threat-model quality, vulnerability-detection accuracy, or catalog-wide ground truth.
"""

from __future__ import annotations

import json

from pydantic import BaseModel, ConfigDict, Field

from app.ai.knowledge import retrieve_tropic_knowledge
from app.ai.provider import MockLLMProvider
from app.ai.reasoning import run_ai_analysis
from app.api.services.project import analyze_project
from app.evaluation.dataset.loader import load_architecture_text, load_scenario
from app.evaluation.kimi_run import fingerprint
from app.evaluation.metrics import quality_rate
from app.evaluation.project_ai_evaluation import failed_mock, mixed_mock_for
from app.evaluation.project_evaluation import (
    GATEWAY_EXPECTED_COUNTS,
    GATEWAY_REFERENCE_VERSION,
    GATEWAY_SCENARIO_ID,
    pipeline_counts,
)
from app.evaluation.tropic_ai_evaluation import tropic_augmented_mock
from app.evaluation.tropic_context_evaluation import evaluate_adversarial_ai_context
from app.evaluation.tropic_retrieval_references import reference_for
from app.knowledge.tropic.retrieve import TropicKnowledgeContext
from app.model.project import TropicKnowledgeView

SCHEMA_VERSION = "tropic_project_ai_integration_eval_v1"


class TropicProjectAIIntegrationEval(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    scenario_id: str
    tropic_disabled_no_context: bool
    candidate_count: int
    applicable_count: int
    direct_count: int
    conditional_count: int
    excluded_not_relevant_count: int
    unresolved_count: int
    context_record_ids: list[str] = Field(default_factory=list)
    captured_prompt_record_ids: list[str] = Field(default_factory=list)
    context_leakage_count: int
    context_precision: float | None = None
    canonical_model_unchanged: bool
    deterministic_repeatability: bool
    ai_output_status: str | None
    accepted_threats: int
    accepted_paths: int
    accepted_tests: int
    rejected_count: int
    provider_failed_status: str | None
    adversarial_prompt_ids: list[str] = Field(default_factory=list)
    adversarial_excludes_not_relevant: bool
    passed: bool


def evaluate_tropic_project_ai_integration() -> TropicProjectAIIntegrationEval:
    spec = load_scenario(GATEWAY_SCENARIO_ID)
    text = load_architecture_text(spec)
    name = spec.architecture_file
    baseline = analyze_project(text, intended_artifact_name=name, run_ai=False)
    before = fingerprint(baseline.analysis)

    disabled_llm = mixed_mock_for(baseline.analysis)
    disabled = analyze_project(text, intended_artifact_name=name, run_ai=True, llm=disabled_llm)
    tropic_in_disabled = any("tropic_knowledge" in user for _task, user in disabled_llm.calls)

    enabled_llm = mixed_mock_for(baseline.analysis)
    first = analyze_project(
        text,
        intended_artifact_name=name,
        run_ai=True,
        use_tropic_knowledge=True,
        llm=enabled_llm,
    )
    second = analyze_project(
        text,
        intended_artifact_name=name,
        run_ai=True,
        use_tropic_knowledge=True,
        llm=mixed_mock_for(baseline.analysis),
    )
    tropic: TropicKnowledgeView = first.tropic_knowledge
    captured = _prompt_ids(enabled_llm)
    reviewed_not_relevant = {
        record_id
        for record_id in tropic.context_record_ids
        if (ref := reference_for(GATEWAY_SCENARIO_ID, record_id)) is not None and ref.relevance == "not_relevant"
    }
    reviewed_applicable = {
        record_id
        for record_id in tropic.context_record_ids
        if (ref := reference_for(GATEWAY_SCENARIO_ID, record_id)) is not None and ref.relevance in {"direct", "conditional"}
    }
    leakage = len(reviewed_not_relevant)
    precision = quality_rate(len(reviewed_applicable), len([item for item in tropic.context_record_ids if reference_for(GATEWAY_SCENARIO_ID, item) is not None]))

    tropic_llm = tropic_augmented_mock(baseline.analysis, retrieve_tropic_knowledge(baseline.analysis))
    safety = analyze_project(
        text,
        intended_artifact_name=name,
        run_ai=True,
        use_tropic_knowledge=True,
        llm=tropic_llm,
    )
    safety_codes = {item.error_code for item in safety.ai_rejected_proposals}

    failed = analyze_project(
        text,
        intended_artifact_name=name,
        run_ai=True,
        use_tropic_knowledge=True,
        llm=failed_mock(),
    )

    adversarial = evaluate_adversarial_ai_context(baseline.analysis)
    adv_llm = MockLLMProvider({})
    from app.evaluation.tropic_applicability_holdout import _hit_from_record
    from app.knowledge.tropic.overlay import load_tropic_overlay

    overlay = load_tropic_overlay()
    hits = []
    for record_id in adversarial.candidate_record_ids:
        record = overlay.get_record(record_id)
        if record is not None:
            hits.append(_hit_from_record(record))
    run_ai_analysis(baseline.analysis, adv_llm, knowledge_context=TropicKnowledgeContext(hits=hits))
    adv_prompt = _prompt_ids(adv_llm)

    unchanged = fingerprint(first.analysis) == before and fingerprint(failed.analysis) == before
    repeatable = tropic.context_record_ids == second.tropic_knowledge.context_record_ids and first.ai_output_status == second.ai_output_status
    counts_ok = pipeline_counts(first.analysis).model_dump() == GATEWAY_EXPECTED_COUNTS[(GATEWAY_SCENARIO_ID, GATEWAY_REFERENCE_VERSION)]
    excluded = {"fido:sca_deb", "fido:sca_i2c", "fido:sca_sk_fi", "fido:sca_sk_microecc", "software:bus_contention"}
    passed = (
        tropic_in_disabled is False
        and disabled.tropic_knowledge.tropic_knowledge_enabled is False
        and tropic.tropic_knowledge_enabled is True
        and tropic.candidate_count == 12
        and tropic.applicable_count == 7
        and tropic.direct_count == 4
        and tropic.conditional_count == 3
        and tropic.excluded_not_relevant_count == 5
        and tropic.unresolved_count == 0
        and captured == tropic.context_record_ids
        and not (excluded & set(captured))
        and leakage == 0
        and unchanged
        and repeatable
        and counts_ok
        and failed.ai_output_status == "provider_failed"
        and failed.tropic_knowledge.candidate_count == 12
        and {"invented_component", "unknown_semantics", "invalid_evidence"} <= safety_codes
        and adversarial.not_relevant_in_context is False
        and set(adv_prompt) == set(adversarial.ai_context_record_ids)
    )
    proposals = first.ai_proposals
    return TropicProjectAIIntegrationEval(
        scenario_id=GATEWAY_SCENARIO_ID,
        tropic_disabled_no_context=not tropic_in_disabled,
        candidate_count=tropic.candidate_count,
        applicable_count=tropic.applicable_count,
        direct_count=tropic.direct_count,
        conditional_count=tropic.conditional_count,
        excluded_not_relevant_count=tropic.excluded_not_relevant_count,
        unresolved_count=tropic.unresolved_count,
        context_record_ids=list(tropic.context_record_ids),
        captured_prompt_record_ids=captured,
        context_leakage_count=leakage,
        context_precision=precision,
        canonical_model_unchanged=unchanged,
        deterministic_repeatability=repeatable,
        ai_output_status=first.ai_output_status,
        accepted_threats=len(proposals.threat_proposals) if proposals else 0,
        accepted_paths=len(proposals.attack_path_proposals) if proposals else 0,
        accepted_tests=len(proposals.test_proposals) if proposals else 0,
        rejected_count=len(first.ai_rejected_proposals),
        provider_failed_status=failed.ai_output_status,
        adversarial_prompt_ids=adv_prompt,
        adversarial_excludes_not_relevant=adversarial.not_relevant_in_context is False,
        passed=passed,
    )


def _prompt_ids(llm: MockLLMProvider) -> list[str]:
    ids: list[str] = []
    for _task, user in llm.calls:
        payload = json.loads(user)
        for item in (payload.get("tropic_knowledge") or {}).get("external_knowledge") or []:
            record_id = item.get("record_id")
            if isinstance(record_id, str) and record_id not in ids:
                ids.append(record_id)
    return ids
