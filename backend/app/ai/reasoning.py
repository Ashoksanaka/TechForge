from __future__ import annotations

import json

from app.ai.diagnostics import sanitize_diagnostic_payload
from app.ai.prompts import (
    ATTACK_PATH_PROMPT_V1,
    ATTACK_PATH_PROMPT_V2,
    PATH_PROMPT_VERSION,
    PATH_PROMPT_VERSION_V2,
    SECURITY_TEST_PROMPT_V1,
    SECURITY_TEST_PROMPT_V2,
    TEST_PROMPT_VERSION,
    TEST_PROMPT_VERSION_V2,
    THREAT_PROMPT_VERSION,
    THREAT_PROMPT_VERSION_V2,
    THREAT_REASONING_PROMPT_V1,
    THREAT_REASONING_PROMPT_V2,
)
from app.ai.knowledge import tropic_ai_context_from_candidates
from app.ai.provider import LLMProvider, NVIDIAKimiProvider, StructuredGeneration
from app.ai.schemas import AIAnalysisResult, AIError, AIProvenance, AIRejectedProposal, TaskKind, utc_now
from app.ai.validator import validate_ai_attack_path, validate_ai_test_proposal, validate_ai_threat_proposal
from app.knowledge.tropic.retrieve import TropicKnowledgeContext
from app.model.canonical import CanonicalModel

_STAGE = {"threats": "threat", "paths": "attack_path", "tests": "security_test"}


def build_ai_context(model: CanonicalModel) -> dict:
    return {
        "system": {"id": model.system.id, "name": model.system.name, "version": model.system.version},
        "components": [
            {
                "id": item.id,
                "name": item.name,
                "type": item.type.value,
                "privilege_level": item.privilege_level.value,
                "trust_level": item.trust_level.value,
            }
            for item in model.components
        ],
        "external_entities": [{"id": item.id, "name": item.name, "trust_level": item.trust_level.value} for item in model.external_entities],
        "interfaces": [
            {
                "id": item.id,
                "name": item.name,
                "protocol": item.protocol,
                "component": item.component,
                "authenticated": item.authenticated.value,
                "encrypted": item.encrypted.value,
                "exposure": item.exposure.value,
            }
            for item in model.interfaces
        ],
        "data_flows": [
            {
                "id": item.id,
                "source": item.source,
                "destination": item.destination,
                "protocol": item.protocol,
                "interface": item.interface,
            }
            for item in model.data_flows
        ],
        "data_stores": [
            {"id": item.id, "name": item.name, "component": item.component, "encrypted": item.encrypted.value}
            for item in model.data_stores
        ],
        "assets": [{"id": item.id, "name": item.name, "criticality": item.criticality.value} for item in model.assets],
        "trust_boundaries": [{"id": item.id, "name": item.name, "between": item.between} for item in model.trust_boundaries],
        "security_properties": [
            {"id": item.id, "name": item.name, "target": item.target, "value": item.value} for item in model.security_properties
        ],
        "attack_surfaces": [
            {
                "id": item.id,
                "name": item.name,
                "component": item.component,
                "interface": item.interface,
                "protocol": item.protocol,
                "authentication": item.authentication.value,
                "encryption": item.encryption.value,
                "exposure": item.exposure.value,
            }
            for item in model.attack_surfaces
        ],
        "threats": [
            {
                "id": item.id,
                "framework": item.framework.value,
                "category": item.category,
                "title": item.title,
                "target": item.target,
                "attack_surface": item.attack_surface,
                "status": item.status.value,
            }
            for item in model.threats
        ],
        "attack_trees": [{"id": item.id, "threat": item.threat, "root_goal": item.root_goal} for item in model.attack_trees],
        "security_tests": [
            {"id": item.id, "threat": item.threat, "type": item.type.value, "target": item.target, "objective": item.objective}
            for item in model.security_tests
        ],
        "evidence_ids": [item.id for item in model.evidence],
    }


def analyze_threats(
    model: CanonicalModel,
    provider: LLMProvider | None = None,
    knowledge_context: TropicKnowledgeContext | None = None,
) -> AIAnalysisResult:
    system, version = _prompt_for("threats", knowledge_context)
    return _run_task(model, provider, "threats", system, version, knowledge_context)


def suggest_attack_paths(
    model: CanonicalModel,
    provider: LLMProvider | None = None,
    knowledge_context: TropicKnowledgeContext | None = None,
) -> AIAnalysisResult:
    system, version = _prompt_for("paths", knowledge_context)
    return _run_task(model, provider, "paths", system, version, knowledge_context)


def suggest_security_tests(
    model: CanonicalModel,
    provider: LLMProvider | None = None,
    knowledge_context: TropicKnowledgeContext | None = None,
) -> AIAnalysisResult:
    system, version = _prompt_for("tests", knowledge_context)
    return _run_task(model, provider, "tests", system, version, knowledge_context)


def run_ai_analysis(
    model: CanonicalModel,
    provider: LLMProvider | None = None,
    knowledge_context: TropicKnowledgeContext | None = None,
) -> AIAnalysisResult:
    chosen = provider or NVIDIAKimiProvider()
    threats = analyze_threats(model, chosen, knowledge_context)
    paths = suggest_attack_paths(model, chosen, knowledge_context)
    tests = suggest_security_tests(model, chosen, knowledge_context)
    combined = (
        f"{THREAT_PROMPT_VERSION_V2}+{PATH_PROMPT_VERSION_V2}+{TEST_PROMPT_VERSION_V2}"
        if knowledge_context is not None
        else f"{THREAT_PROMPT_VERSION}+{PATH_PROMPT_VERSION}+{TEST_PROMPT_VERSION}"
    )
    return AIAnalysisResult(
        threat_proposals=list(threats.threat_proposals),
        attack_path_proposals=list(paths.attack_path_proposals),
        test_proposals=list(tests.test_proposals),
        provenance=AIProvenance(
            provider=threats.provenance.provider,
            model=threats.provenance.model,
            prompt_version=combined,
            reasoning_effort=threats.provenance.reasoning_effort,
            timestamp=utc_now(),
            source_model_version=threats.provenance.source_model_version,
        ),
        errors=[*threats.errors, *paths.errors, *tests.errors],
        rejected_proposals=[*threats.rejected_proposals, *paths.rejected_proposals, *tests.rejected_proposals],
    )


def _run_task(
    model: CanonicalModel,
    provider: LLMProvider | None,
    task: TaskKind,
    system: str,
    prompt_version: str,
    knowledge_context: TropicKnowledgeContext | None = None,
) -> AIAnalysisResult:
    chosen = provider or NVIDIAKimiProvider()
    provenance = _provenance(chosen, prompt_version)
    payload: dict = {"task": task, "canonical_model": build_ai_context(model)}
    validator_context = knowledge_context
    if knowledge_context is not None:
        ai_ctx = tropic_ai_context_from_candidates(model, knowledge_context)
        payload["tropic_knowledge"] = ai_ctx.to_prompt_blob()
        validator_context = ai_ctx.to_knowledge_context()
    user = json.dumps(payload, sort_keys=True)
    stage = _STAGE[task]
    try:
        generation = chosen.generate_structured(system, user, task)
    except Exception:
        err = AIError(code="http_error", message="Provider raised an unexpected error.")
        return AIAnalysisResult(
            provenance=provenance,
            errors=[err],
            rejected_proposals=[_parse_failure_record(stage, err, provenance)],
        )
    provenance = _with_generation(provenance, generation)
    if not generation.ok or generation.data is None:
        err = AIError(
            code=generation.error_code or "provider_unavailable",
            message=generation.error_message or "Provider failed.",
        )
        return AIAnalysisResult(
            provenance=provenance,
            errors=[err],
            rejected_proposals=[_parse_failure_record(stage, err, provenance)],
        )
    raw_list = generation.data.get("proposals")
    if not isinstance(raw_list, list):
        err = AIError(code="schema_validation_failure", message="Response JSON must contain a proposals array.")
        return AIAnalysisResult(
            provenance=provenance,
            errors=[err],
            rejected_proposals=[_parse_failure_record(stage, err, provenance)],
        )
    threats, paths, tests, errors, rejected = [], [], [], [], []
    seen_threats: set[tuple[str, str, str, str]] = set()
    seen_paths: set[tuple[str, str]] = set()
    seen_tests: set[tuple[str, str, str, str]] = set()
    for index, raw in enumerate(raw_list):
        if not isinstance(raw, dict):
            err = AIError(code="schema_validation_failure", message="Proposal must be an object.")
            errors.append(err)
            rejected.append(_rejected_record(stage, index, err, provenance, proposal=None, parse_failure=True))
            continue
        if task == "threats":
            item, err = validate_ai_threat_proposal(model, raw, seen_threats, validator_context)
            if item:
                threats.append(item)
            if err:
                errors.append(err)
                rejected.append(_rejected_record(stage, index, err, provenance, raw))
        elif task == "paths":
            item, err = validate_ai_attack_path(model, raw, seen_paths, validator_context)
            if item:
                paths.append(item)
            if err:
                errors.append(err)
                rejected.append(_rejected_record(stage, index, err, provenance, raw))
        else:
            item, err = validate_ai_test_proposal(model, raw, seen_tests, validator_context)
            if item:
                tests.append(item)
            if err:
                errors.append(err)
                rejected.append(_rejected_record(stage, index, err, provenance, raw))
    return AIAnalysisResult(
        threat_proposals=threats,
        attack_path_proposals=paths,
        test_proposals=tests,
        provenance=provenance,
        errors=errors,
        rejected_proposals=rejected,
    )


def _prompt_for(task: TaskKind, knowledge_context: TropicKnowledgeContext | None) -> tuple[str, str]:
    if knowledge_context is None:
        mapping = {
            "threats": (THREAT_REASONING_PROMPT_V1, THREAT_PROMPT_VERSION),
            "paths": (ATTACK_PATH_PROMPT_V1, PATH_PROMPT_VERSION),
            "tests": (SECURITY_TEST_PROMPT_V1, TEST_PROMPT_VERSION),
        }
    else:
        mapping = {
            "threats": (THREAT_REASONING_PROMPT_V2, THREAT_PROMPT_VERSION_V2),
            "paths": (ATTACK_PATH_PROMPT_V2, PATH_PROMPT_VERSION_V2),
            "tests": (SECURITY_TEST_PROMPT_V2, TEST_PROMPT_VERSION_V2),
        }
    return mapping[task]


def _rejected_record(
    stage: str,
    index: int | None,
    err: AIError,
    provenance: AIProvenance,
    proposal: dict | None = None,
    parse_failure: bool = False,
) -> AIRejectedProposal:
    payload = None
    if isinstance(proposal, dict):
        sanitized = sanitize_diagnostic_payload(proposal)
        payload = sanitized if isinstance(sanitized, dict) else {"_truncated": True, "preview": str(sanitized)}
    return AIRejectedProposal(
        stage=stage,  # type: ignore[arg-type]
        index=index,
        error_code=err.code,
        error_message=err.message,
        proposal=payload,
        parse_failure=parse_failure,
        provider=provenance.provider,
        model=provenance.model,
    )


def _parse_failure_record(stage: str, err: AIError, provenance: AIProvenance) -> AIRejectedProposal:
    message = sanitize_diagnostic_payload(err.message)
    bounded = message if isinstance(message, str) else str(message)
    return _rejected_record(
        stage,
        None,
        AIError(code=err.code, message=bounded),
        provenance,
        proposal=None,
        parse_failure=True,
    )


def _provenance(provider: LLMProvider, prompt_version: str) -> AIProvenance:
    model_name = getattr(getattr(provider, "config", None), "model", None) or "mock"
    effort = getattr(getattr(provider, "config", None), "reasoning_effort", None) or "high"
    name = "nvidia" if provider.__class__.__name__.startswith("NVIDIA") else "mock"
    return AIProvenance(
        provider=name,
        model=model_name,
        prompt_version=prompt_version,
        reasoning_effort=effort,
        timestamp=utc_now(),
    )


def _with_generation(provenance: AIProvenance, generation: StructuredGeneration) -> AIProvenance:
    return provenance.model_copy(
        update={
            "provider": generation.provider or provenance.provider,
            "model": generation.model or provenance.model,
            "source_model_version": generation.source_model_version,
        }
    )
