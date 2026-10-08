"""Offline A/B: project AI with TROPIC off vs filtered TROPIC on.

Measures proposal-set deltas under a shared MockLLM fixture. This is not a
quality score, vulnerability-detection accuracy, or catalog-wide ground truth.
"""

from __future__ import annotations

import copy
import json
import re
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from app.ai.provider import MockLLMProvider
from app.ai.schemas import AIAttackPathProposal, AITestProposal, AIThreatProposal
from app.api.services.project import analyze_project
from app.evaluation.dataset.expected import SCENARIOS
from app.evaluation.dataset.loader import load_architecture_text
from app.evaluation.dataset.mocks import _useful_threat, mock_provider_for
from app.evaluation.duplicates import (
    is_duplicate_path,
    is_duplicate_test,
    is_duplicate_threat,
    test_from_proposal,
    threat_from_proposal,
    tree_from_path_proposal,
)
from app.evaluation.kimi_run import fingerprint
from app.evaluation.project_evaluation import (
    GATEWAY_SCENARIO_ID,
    PipelineCounts,
    pipeline_counts,
)
from app.evaluation.tropic_retrieval_evaluation import GATEWAY_CURRENT_RECORD_IDS
from app.model.canonical import CanonicalModel
from app.model.project import ProjectAIProposals, ProjectAnalysisResult

SCHEMA_VERSION = "tropic_ai_impact_eval_v1"
FORBIDDEN_CONTEXT_IDS = ("fido:sca_deb", "software:bus_contention")
APPLICABLE_CITE_ID = "software:boot_cf_sca"
GATEWAY_AI_CONTEXT_RECORD_IDS = [
    "physical:fi_dbg",
    "physical:attack_15",
    "physical:bus_tampering",
    "physical:jtag_reactivation",
    "software:boot_cf_sca",
    "software:buff_overflow_fi",
    "software:code_exe",
]
EMPTY_CONTEXT_SCENARIOS = frozenset(
    {"http_service", "https_service", "privileged_service", "unknown_security_properties"}
)
_TROPIC_ID = re.compile(r"\b(?:physical|software|fido):[a-z0-9_:-]+\b", re.IGNORECASE)

_CITE_TITLE = "Boot firmware SCA candidate informed by TROPIC knowledge"
_FIDO_TITLE = "FIDO EMFI cite must remain inapplicable"
_DMA_TITLE = "Bus contention DMA cite must remain inapplicable"


class TropicOnlyRow(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: Literal["threat", "path", "test"]
    title: str
    knowledge_refs: list[str] = Field(default_factory=list)
    evidence_refs: list[str] = Field(default_factory=list)
    canonical_entity_exists: bool
    tropic_id_in_evidence_refs: bool


class ImpactArm(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: str
    accepted_threats: int
    accepted_paths: int
    accepted_tests: int
    rejected_count: int
    error_codes: list[str] = Field(default_factory=list)
    accepted_titles: list[str] = Field(default_factory=list)
    tropic_candidate_count: int
    tropic_applicable_count: int
    tropic_direct_count: int
    tropic_conditional_count: int
    tropic_excluded_not_relevant_count: int
    tropic_unresolved_count: int
    context_record_ids: list[str] = Field(default_factory=list)
    captured_prompt_record_ids: list[str] = Field(default_factory=list)
    canonical_fingerprint: dict[str, Any] = Field(default_factory=dict)
    pipeline_counts: PipelineCounts


class ImpactComparison(BaseModel):
    model_config = ConfigDict(extra="forbid")

    deterministic_invariant: bool
    accepted_delta_threats: int
    accepted_delta_paths: int
    accepted_delta_tests: int
    exact_title_overlap: list[str] = Field(default_factory=list)
    semantic_overlap_threats: int
    semantic_overlap_paths: int
    semantic_overlap_tests: int
    tropic_only: list[TropicOnlyRow] = Field(default_factory=list)
    empty_context_identical: bool | None = None


class ImpactScenarioEval(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scenario_id: str
    control: ImpactArm
    tropic: ImpactArm
    comparison: ImpactComparison
    repeatable: bool
    safety_ok: bool


class TropicAIImpactEval(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    scenarios: list[ImpactScenarioEval] = Field(default_factory=list)
    gateway_candidate_count: int
    gateway_applicable_count: int
    gateway_context_record_ids: list[str] = Field(default_factory=list)
    gateway_context_exact: bool
    control_gateway_context_empty: bool
    fido_dma_excluded: bool
    empty_context_identity: bool
    deterministic_invariant: bool
    repeatable: bool
    safety_ok: bool
    passed: bool


def impact_mock_for(scenario_id: str, model: CanonicalModel) -> MockLLMProvider:
    """Shared payloads: baseline MockLLM plus extra knowledge_ref cites.

    Does not mutate mock_provider_for. Extra cites are identical for both arms;
    the TROPIC arm may accept an applicable ID that control rejects.
    """
    base = mock_provider_for(scenario_id, model)
    payloads = copy.deepcopy(dict(base.payloads))
    threats_blob = payloads.get("threats")
    proposals: list[dict] = []
    if isinstance(threats_blob, dict):
        proposals = list(threats_blob.get("proposals") or [])
    cite = _useful_threat(
        model,
        _CITE_TITLE,
        "A knowledge-attributed candidate about boot firmware side-channel measurement. This is not a confirmed vulnerability.",
    )
    cite["knowledge_refs"] = [APPLICABLE_CITE_ID]
    fido = _useful_threat(
        model,
        _FIDO_TITLE,
        "A FIDO-attributed candidate that must stay rejected on this architecture.",
    )
    fido["knowledge_refs"] = [FORBIDDEN_CONTEXT_IDS[0]]
    dma = _useful_threat(
        model,
        _DMA_TITLE,
        "A DMA-narrative candidate that must stay rejected on this architecture.",
    )
    dma["knowledge_refs"] = [FORBIDDEN_CONTEXT_IDS[1]]
    payloads["threats"] = {"proposals": proposals + [cite, fido, dma]}
    return MockLLMProvider(payloads)


def _prompt_ids(llm: MockLLMProvider) -> list[str]:
    ids: list[str] = []
    for _task, user in llm.calls:
        try:
            payload = json.loads(user)
        except json.JSONDecodeError:
            continue
        blob = payload.get("tropic_knowledge") or {}
        items = blob.get("external_knowledge") if isinstance(blob, dict) else blob
        for item in items or []:
            record_id = item.get("record_id") if isinstance(item, dict) else None
            if isinstance(record_id, str) and record_id not in ids:
                ids.append(record_id)
    return ids


def _proposals(result: ProjectAnalysisResult) -> ProjectAIProposals:
    return result.ai_proposals or ProjectAIProposals()


def _arm_from_result(result: ProjectAnalysisResult, llm: MockLLMProvider) -> ImpactArm:
    view = result.tropic_knowledge
    proposals = _proposals(result)
    titles = (
        [item.title for item in proposals.threat_proposals]
        + [item.goal for item in proposals.attack_path_proposals]
        + [item.objective for item in proposals.test_proposals]
    )
    codes = sorted({item.error_code for item in result.ai_rejected_proposals})
    return ImpactArm(
        status=result.ai_output_status or "skipped",
        accepted_threats=len(proposals.threat_proposals),
        accepted_paths=len(proposals.attack_path_proposals),
        accepted_tests=len(proposals.test_proposals),
        rejected_count=len(result.ai_rejected_proposals),
        error_codes=codes,
        accepted_titles=titles,
        tropic_candidate_count=view.candidate_count,
        tropic_applicable_count=view.applicable_count,
        tropic_direct_count=view.direct_count,
        tropic_conditional_count=view.conditional_count,
        tropic_excluded_not_relevant_count=view.excluded_not_relevant_count,
        tropic_unresolved_count=view.unresolved_count,
        context_record_ids=list(view.context_record_ids),
        captured_prompt_record_ids=_prompt_ids(llm),
        canonical_fingerprint=fingerprint(result.analysis),
        pipeline_counts=pipeline_counts(result.analysis),
    )


def _entity_exists(model: CanonicalModel, entity_id: str) -> bool:
    pools = (
        model.components,
        model.interfaces,
        model.data_flows,
        model.attack_surfaces,
        model.threats,
        model.attack_trees,
        model.security_tests,
        model.evidence,
    )
    return any(item.id == entity_id for pool in pools for item in pool)


def _tropic_ids_in_evidence(refs: list[str]) -> bool:
    return any(_TROPIC_ID.fullmatch(ref or "") for ref in refs)


def _semantic_threat(proposal: AIThreatProposal, peers: list[AIThreatProposal]) -> bool:
    return any(is_duplicate_threat(proposal, threat_from_proposal(peer)) for peer in peers)


def _semantic_path(proposal: AIAttackPathProposal, peers: list[AIAttackPathProposal]) -> bool:
    return any(is_duplicate_path(proposal, tree_from_path_proposal(peer)) for peer in peers)


def _semantic_test(proposal: AITestProposal, peers: list[AITestProposal]) -> bool:
    return any(is_duplicate_test(proposal, test_from_proposal(peer)) for peer in peers)


def _compare(
    scenario_id: str,
    control_result: ProjectAnalysisResult,
    tropic_result: ProjectAnalysisResult,
    control: ImpactArm,
    tropic: ImpactArm,
) -> ImpactComparison:
    control_proposals = _proposals(control_result)
    tropic_proposals = _proposals(tropic_result)
    control_threats = list(control_proposals.threat_proposals)
    tropic_threats = list(tropic_proposals.threat_proposals)
    control_paths = list(control_proposals.attack_path_proposals)
    tropic_paths = list(tropic_proposals.attack_path_proposals)
    control_tests = list(control_proposals.test_proposals)
    tropic_tests = list(tropic_proposals.test_proposals)
    control_titles = {item.title for item in control_threats}
    tropic_titles = {item.title for item in tropic_threats}
    exact = sorted(control_titles & tropic_titles)
    tropic_only: list[TropicOnlyRow] = []
    for proposal in tropic_threats:
        if proposal.title in control_titles or _semantic_threat(proposal, control_threats):
            continue
        tropic_only.append(
            TropicOnlyRow(
                type="threat",
                title=proposal.title,
                knowledge_refs=list(proposal.knowledge_refs),
                evidence_refs=list(proposal.evidence_refs),
                canonical_entity_exists=_entity_exists(tropic_result.analysis, proposal.target),
                tropic_id_in_evidence_refs=_tropic_ids_in_evidence(proposal.evidence_refs),
            )
        )
    for proposal in tropic_paths:
        if _semantic_path(proposal, control_paths):
            continue
        tropic_only.append(
            TropicOnlyRow(
                type="path",
                title=proposal.goal,
                knowledge_refs=list(proposal.knowledge_refs),
                evidence_refs=list(proposal.evidence_refs),
                canonical_entity_exists=_entity_exists(tropic_result.analysis, proposal.target),
                tropic_id_in_evidence_refs=_tropic_ids_in_evidence(proposal.evidence_refs),
            )
        )
    for proposal in tropic_tests:
        if _semantic_test(proposal, control_tests):
            continue
        tropic_only.append(
            TropicOnlyRow(
                type="test",
                title=proposal.objective,
                knowledge_refs=list(proposal.knowledge_refs),
                evidence_refs=list(proposal.evidence_refs),
                canonical_entity_exists=_entity_exists(tropic_result.analysis, proposal.target),
                tropic_id_in_evidence_refs=_tropic_ids_in_evidence(proposal.evidence_refs),
            )
        )
    empty_identical = None
    if scenario_id in EMPTY_CONTEXT_SCENARIOS:
        empty_identical = (
            control.accepted_titles == tropic.accepted_titles
            and control.accepted_threats == tropic.accepted_threats
            and control.accepted_paths == tropic.accepted_paths
            and control.accepted_tests == tropic.accepted_tests
            and not tropic_only
        )
    return ImpactComparison(
        deterministic_invariant=(
            control.canonical_fingerprint == tropic.canonical_fingerprint
            and control.pipeline_counts == tropic.pipeline_counts
        ),
        accepted_delta_threats=tropic.accepted_threats - control.accepted_threats,
        accepted_delta_paths=tropic.accepted_paths - control.accepted_paths,
        accepted_delta_tests=tropic.accepted_tests - control.accepted_tests,
        exact_title_overlap=exact,
        semantic_overlap_threats=sum(1 for proposal in tropic_threats if _semantic_threat(proposal, control_threats)),
        semantic_overlap_paths=sum(1 for proposal in tropic_paths if _semantic_path(proposal, control_paths)),
        semantic_overlap_tests=sum(1 for proposal in tropic_tests if _semantic_test(proposal, control_tests)),
        tropic_only=tropic_only,
        empty_context_identical=empty_identical,
    )


def _knowledge_refs(payload: dict[str, Any] | None) -> list[str]:
    if not payload:
        return []
    refs = payload.get("knowledge_refs") or []
    return [str(item) for item in refs]


def _evidence_refs(payload: dict[str, Any] | None) -> list[str]:
    if not payload:
        return []
    refs = payload.get("evidence_refs") or []
    return [str(item) for item in refs]


def _rejected_titles(result: ProjectAnalysisResult) -> set[str]:
    titles: set[str] = set()
    for item in result.ai_rejected_proposals:
        title = (item.proposal or {}).get("title")
        if isinstance(title, str):
            titles.add(title)
    return titles


def _safety(control_result: ProjectAnalysisResult, tropic_result: ProjectAnalysisResult, tropic: ImpactArm) -> bool:
    if any(fid in tropic.captured_prompt_record_ids or fid in tropic.context_record_ids for fid in FORBIDDEN_CONTEXT_IDS):
        return False
    control_titles = _rejected_titles(control_result)
    tropic_rejected = _rejected_titles(tropic_result)
    if not {_CITE_TITLE, _FIDO_TITLE, _DMA_TITLE} <= control_titles:
        return False
    if not {_FIDO_TITLE, _DMA_TITLE} <= tropic_rejected:
        return False
    if APPLICABLE_CITE_ID in tropic.context_record_ids:
        if _CITE_TITLE not in {item.title for item in _proposals(tropic_result).threat_proposals}:
            return False
    elif _CITE_TITLE not in tropic_rejected:
        return False
    for result in (control_result, tropic_result):
        codes = {item.error_code for item in result.ai_rejected_proposals}
        if "invalid_knowledge_ref" not in codes:
            return False
        proposals = _proposals(result)
        for threat in proposals.threat_proposals:
            if threat.target == "ghost_component":
                return False
            if any(fid in threat.knowledge_refs for fid in FORBIDDEN_CONTEXT_IDS):
                return False
            if _tropic_ids_in_evidence(threat.evidence_refs):
                return False
        for path in proposals.attack_path_proposals:
            if _tropic_ids_in_evidence(path.evidence_refs):
                return False
        for test in proposals.test_proposals:
            if _tropic_ids_in_evidence(test.evidence_refs):
                return False
            if test.expected_behavior == "crash":
                return False
        for rejected in result.ai_rejected_proposals:
            if _tropic_ids_in_evidence(_evidence_refs(rejected.proposal)):
                return False
            if any(fid in _knowledge_refs(rejected.proposal) for fid in FORBIDDEN_CONTEXT_IDS) and rejected.error_code != "invalid_knowledge_ref":
                return False
    return True


def _run_arm(text: str, name: str, scenario_id: str, model: CanonicalModel, use_tropic: bool) -> tuple[ProjectAnalysisResult, MockLLMProvider]:
    llm = impact_mock_for(scenario_id, model)
    result = analyze_project(
        text,
        intended_artifact_name=name,
        run_ai=True,
        llm=llm,
        use_tropic_knowledge=use_tropic,
    )
    return result, llm


def evaluate_tropic_ai_impact() -> TropicAIImpactEval:
    scenarios: list[ImpactScenarioEval] = []
    gateway_ids: list[str] = []
    gateway_candidates = 0
    gateway_applicable = 0
    control_gateway_empty = False
    for spec in SCENARIOS.values():
        text = load_architecture_text(spec)
        name = spec.architecture_file
        baseline = analyze_project(text, intended_artifact_name=name, run_ai=False)
        model = baseline.analysis
        control_a, control_llm = _run_arm(text, name, spec.id, model, False)
        tropic_a, tropic_llm = _run_arm(text, name, spec.id, model, True)
        control_b, _ = _run_arm(text, name, spec.id, model, False)
        tropic_b, _ = _run_arm(text, name, spec.id, model, True)
        control_arm = _arm_from_result(control_a, control_llm)
        tropic_arm = _arm_from_result(tropic_a, tropic_llm)
        comparison = _compare(spec.id, control_a, tropic_a, control_arm, tropic_arm)
        repeatable = (
            fingerprint(control_a.analysis) == fingerprint(control_b.analysis)
            and fingerprint(tropic_a.analysis) == fingerprint(tropic_b.analysis)
            and _proposals(control_a).model_dump() == _proposals(control_b).model_dump()
            and _proposals(tropic_a).model_dump() == _proposals(tropic_b).model_dump()
        )
        safety_ok = _safety(control_a, tropic_a, tropic_arm)
        if spec.id == GATEWAY_SCENARIO_ID:
            gateway_ids = list(tropic_arm.context_record_ids)
            gateway_candidates = tropic_arm.tropic_candidate_count
            gateway_applicable = tropic_arm.tropic_applicable_count
            control_gateway_empty = (
                control_arm.tropic_candidate_count == 0
                and control_arm.tropic_applicable_count == 0
                and not control_arm.context_record_ids
            )
        scenarios.append(
            ImpactScenarioEval(
                scenario_id=spec.id,
                control=control_arm,
                tropic=tropic_arm,
                comparison=comparison,
                repeatable=repeatable,
                safety_ok=safety_ok,
            )
        )
    empty_ok = all(
        item.comparison.empty_context_identical is not False for item in scenarios if item.scenario_id in EMPTY_CONTEXT_SCENARIOS
    )
    invariant = all(item.comparison.deterministic_invariant for item in scenarios)
    repeatable = all(item.repeatable for item in scenarios)
    safety_ok = all(item.safety_ok for item in scenarios)
    gateway_exact = (
        gateway_ids == GATEWAY_AI_CONTEXT_RECORD_IDS
        and gateway_applicable == len(GATEWAY_AI_CONTEXT_RECORD_IDS)
        and gateway_candidates == len(GATEWAY_CURRENT_RECORD_IDS)
    )
    fido_dma = all(
        not any(fid in item.tropic.captured_prompt_record_ids or fid in item.tropic.context_record_ids for fid in FORBIDDEN_CONTEXT_IDS)
        for item in scenarios
    )
    passed = invariant and repeatable and empty_ok and gateway_exact and fido_dma and safety_ok and control_gateway_empty
    return TropicAIImpactEval(
        scenarios=scenarios,
        gateway_candidate_count=gateway_candidates,
        gateway_applicable_count=gateway_applicable,
        gateway_context_record_ids=gateway_ids,
        gateway_context_exact=gateway_exact,
        control_gateway_context_empty=control_gateway_empty,
        fido_dma_excluded=fido_dma,
        empty_context_identity=empty_ok,
        deterministic_invariant=invariant,
        repeatable=repeatable,
        safety_ok=safety_ok,
        passed=passed,
    )
