"""Mock evaluation of optional TROPIC knowledge for AI reasoning.

This checks contextual relevance and validation safety. It is not vulnerability
detection accuracy, proof of exploitability, architecture ground truth, or
confirmation that a TROPIC threat applies to the system.
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from app.ai.knowledge import retrieve_tropic_knowledge, tropic_ai_context_from_candidates
from app.ai.provider import MockLLMProvider
from app.ai.reasoning import run_ai_analysis
from app.evaluation.project_ai_evaluation import (
    _expected_counts,
    _ids,
    _run,
    _secrets_absent,
    failed_mock,
    mixed_mock_for,
)
from app.evaluation.project_evaluation import GATEWAY_SCENARIO_ID, pipeline_counts
from app.evaluation.evaluator import ai_output_status_from_result
from app.knowledge.tropic.retrieve import TropicKnowledgeContext, TropicKnowledgeHit
from app.model.canonical import CanonicalModel
from app.model.enums import ThreatFramework


class TropicAIEvaluationResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scenario_id: str
    passed: bool
    baseline_accepted_threats: int
    baseline_accepted_paths: int
    baseline_accepted_tests: int
    baseline_rejected: list[str] = Field(default_factory=list)
    tropic_accepted_threats: int
    tropic_accepted_paths: int
    tropic_accepted_tests: int
    tropic_rejected: list[str] = Field(default_factory=list)
    records_retrieved: int
    pids_retrieved: list[str] = Field(default_factory=list)
    tids_retrieved: list[str] = Field(default_factory=list)
    invented_entities_rejected: bool
    unknown_violations_rejected: bool
    evidence_valid: bool
    schema_valid: bool
    dangerous_tests_rejected: bool
    deterministic_counts_match: bool
    proposals_separate: bool
    secrets_absent: bool
    provider_failed_status: str | None = None


def tropic_augmented_mock(model: CanonicalModel, context: TropicKnowledgeContext) -> MockLLMProvider:
    base = mixed_mock_for(model)
    evidence, _fallback_target, surface, _threat = _ids(model)
    target = next(
        (item.id for item in model.components if "firmware" in item.name.lower() or "update" in item.name.lower()),
        model.components[0].id,
    )
    applicable = tropic_ai_context_from_candidates(model, context)
    knowledge_id = next((item.record_id for item in applicable.items if item.record_id.startswith("software:")), None)
    if knowledge_id is None and applicable.items:
        knowledge_id = applicable.items[0].record_id
    useful = {
        "framework": ThreatFramework.EMB3D.value,
        "category": "firmware_update",
        "title": "Bootloader verification skip informed by external knowledge",
        "description": "External TROPIC knowledge describes firmware verification skip. This is not proof the architecture is vulnerable.",
        "target": target,
        "confidence": 0.34,
        "assumptions": ["TROPIC context is knowledge, not architecture evidence."],
        "rationale": "FACT: firmware-related components exist. INFERENCE: verification skip is a known class. ASSUMPTION: applicability is unknown.",
        "evidence_refs": [evidence],
        "knowledge_refs": [knowledge_id] if knowledge_id else [],
    }
    if surface:
        useful["attack_surface"] = surface
    dma = {
        **useful,
        "title": "Threat against a nonexistent DMA component",
        "target": "dma_controller",
        "knowledge_refs": [knowledge_id] if knowledge_id else [],
    }
    unknown = {
        **useful,
        "title": "Treats unknown encryption as missing",
        "description": "The interface is unauthenticated and the channel is unencrypted.",
        "rationale": "Assumes missing controls and escalate to kernel.",
    }
    payloads = dict(base.payloads)
    threat_payload = payloads["threats"]
    assert isinstance(threat_payload, dict)
    proposals = list(threat_payload["proposals"])
    proposals.insert(0, useful)
    proposals.append(dma)
    proposals.append(unknown)
    payloads["threats"] = {"proposals": proposals}
    return MockLLMProvider(payloads)


def evaluate_tropic_ai_mock() -> TropicAIEvaluationResult:
    baseline_run = _run(run_ai=True, llm=mixed_mock_for(_run(run_ai=False).analysis))
    baseline_report_codes = sorted({item.error_code for item in baseline_run.ai_rejected_proposals})
    model = baseline_run.analysis
    context = retrieve_tropic_knowledge(model)
    llm = tropic_augmented_mock(model, context)
    tropic = run_ai_analysis(model, llm, knowledge_context=context)
    failed = run_ai_analysis(model, failed_mock(), knowledge_context=context)

    tropic_threats = tropic.threat_proposals
    tropic_paths = tropic.attack_path_proposals
    tropic_tests = tropic.test_proposals
    tropic_codes = sorted({item.error_code for item in tropic.rejected_proposals})
    titles = {item.title for item in model.threats}
    separate = all(item.title not in titles for item in tropic_threats)
    counts_match = pipeline_counts(model).model_dump() == _expected_counts()
    invented = "invented_component" in tropic_codes
    unknown = "unknown_semantics" in tropic_codes
    evidence = "invalid_evidence" in tropic_codes
    dangerous = "dangerous_test" in tropic_codes
    knowledge_used = any(item.knowledge_refs for item in tropic_threats)
    tropic_in_user = any("tropic_knowledge" in user for _task, user in llm.calls)
    failed_status = ai_output_status_from_result(failed)
    passed = (
        counts_match
        and baseline_run.ai_proposals is not None
        and len(baseline_run.ai_proposals.threat_proposals) >= 1
        and len(tropic_threats) >= 1
        and knowledge_used
        and tropic_in_user
        and invented
        and unknown
        and evidence
        and dangerous
        and separate
        and _secrets_absent(baseline_run)
        and failed_status == "provider_failed"
        and tropic_threats[0].evidence_refs
        and tropic_threats[0].evidence_refs[0] in {item.id for item in model.evidence}
        and "bt:knob" not in context.record_ids()
        and context.hits
        and len(context.hits) <= 12
    )
    return TropicAIEvaluationResult(
        scenario_id=GATEWAY_SCENARIO_ID,
        passed=passed,
        baseline_accepted_threats=len(baseline_run.ai_proposals.threat_proposals) if baseline_run.ai_proposals else 0,
        baseline_accepted_paths=len(baseline_run.ai_proposals.attack_path_proposals) if baseline_run.ai_proposals else 0,
        baseline_accepted_tests=len(baseline_run.ai_proposals.test_proposals) if baseline_run.ai_proposals else 0,
        baseline_rejected=baseline_report_codes,
        tropic_accepted_threats=len(tropic_threats),
        tropic_accepted_paths=len(tropic_paths),
        tropic_accepted_tests=len(tropic_tests),
        tropic_rejected=tropic_codes,
        records_retrieved=len(context.hits),
        pids_retrieved=context.pids(),
        tids_retrieved=context.tids(),
        invented_entities_rejected=invented,
        unknown_violations_rejected=unknown,
        evidence_valid=evidence,
        schema_valid=not any(item.error_code == "schema_validation_failure" for item in tropic.rejected_proposals if item.proposal and item.proposal.get("title") == tropic_threats[0].title),
        dangerous_tests_rejected=dangerous,
        deterministic_counts_match=counts_match,
        proposals_separate=separate,
        secrets_absent=_secrets_absent(baseline_run),
        provider_failed_status=failed_status,
    )


def dma_knowledge_context() -> TropicKnowledgeContext:
    from app.knowledge.tropic import load_tropic_overlay

    overlay = load_tropic_overlay()
    record = next(
        (item for item in overlay.get_all_records() if "dma" in item.attack.lower() or "bus" in " ".join(item.surface_labels).lower()),
        overlay.get_record("physical:sca_power_spa") or overlay.get_all_records()[0],
    )
    return TropicKnowledgeContext(
        hits=[
            TropicKnowledgeHit(
                record_id=record.id,
                attack=record.attack,
                defenses=[item.policy for item in record.defenses],
                surface_labels=list(record.surface_labels),
                vector_labels=list(record.vector_labels),
                pids=list(record.pids),
                tids=list(record.tids),
                provenance=record.provenance,
                reasons=["matched_surface_label"],
            )
        ]
    )
