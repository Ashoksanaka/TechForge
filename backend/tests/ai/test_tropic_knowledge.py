from __future__ import annotations

import json

from app.ai.knowledge import retrieve_tropic_knowledge, tropic_ai_context_from_candidates
from app.ai.prompts import THREAT_REASONING_PROMPT_V1, THREAT_REASONING_PROMPT_V2
from app.ai.provider import MockLLMProvider
from app.ai.reasoning import analyze_threats, run_ai_analysis
from app.ai.validator import validate_ai_threat_proposal
from app.api.services.deterministic import enrich_canonical_model
from app.evaluation.dataset.loader import load_architecture_text, load_scenario
from app.evaluation.project_evaluation import GATEWAY_EXPECTED_COUNTS, GATEWAY_REFERENCE_VERSION, GATEWAY_SCENARIO_ID, pipeline_counts
from app.extraction.mermaid import parse_mermaid
from app.extraction.semantic import build_canonical_model
from app.knowledge.tropic.retrieve import TropicKnowledgeContext
from app.security.threats import generate_threats
from tests.ai.conftest import sample_model, valid_threat_payload


def test_no_knowledge_context_keeps_v1_behavior() -> None:
    model = sample_model()
    provider = MockLLMProvider({"threats": {"proposals": [valid_threat_payload()]}})
    result = analyze_threats(model, provider)
    assert result.provenance.prompt_version == "THREAT_REASONING_PROMPT_V1"
    task, user = provider.calls[0]
    payload = json.loads(user)
    assert task == "threats"
    assert set(payload) == {"task", "canonical_model"}
    assert "tropic_knowledge" not in payload
    assert THREAT_REASONING_PROMPT_V1 != THREAT_REASONING_PROMPT_V2


def test_knowledge_context_uses_v2_and_reaches_mock() -> None:
    spec = load_scenario(GATEWAY_SCENARIO_ID)
    model = build_canonical_model(parse_mermaid(load_architecture_text(spec)), spec.architecture_file)
    enrich_canonical_model(model, run_validation=True)
    context = retrieve_tropic_knowledge(model)
    assert context.hits
    ai_ctx = tropic_ai_context_from_candidates(model, context)
    hit_id = ai_ctx.record_ids()[0]
    evidence = model.evidence[0].id
    target = model.components[0].id
    provider = MockLLMProvider(
        {
            "threats": {
                "proposals": [
                    {
                        "framework": "EMB3D",
                        "category": "firmware_update",
                        "title": "Knowledge-informed firmware proposal",
                        "description": "Uses TROPIC as context only.",
                        "target": target,
                        "confidence": 0.3,
                        "assumptions": ["Knowledge is not evidence."],
                        "rationale": "FACT: component exists.",
                        "evidence_refs": [evidence],
                        "knowledge_refs": [hit_id],
                    }
                ]
            }
        }
    )
    result = run_ai_analysis(model, provider, knowledge_context=context)
    assert "THREAT_REASONING_PROMPT_V2" in result.provenance.prompt_version
    assert result.threat_proposals
    assert result.threat_proposals[0].knowledge_refs == [hit_id]
    assert result.threat_proposals[0].evidence_refs == [evidence]
    user = provider.calls[0][1]
    payload = json.loads(user)
    assert "tropic_knowledge" in payload
    assert payload["tropic_knowledge"]["disclaimer"]
    assert "external_knowledge" in payload["tropic_knowledge"]
    prompt_ids = [item["record_id"] for item in payload["tropic_knowledge"]["external_knowledge"]]
    assert prompt_ids == ai_ctx.record_ids()
    assert len(prompt_ids) == 7
    assert "fido:sca_deb" not in prompt_ids
    assert "software:bus_contention" not in prompt_ids
    assert {item["classification"] for item in payload["tropic_knowledge"]["external_knowledge"]} <= {"direct", "conditional"}
    assert pipeline_counts(model).model_dump() == GATEWAY_EXPECTED_COUNTS[(GATEWAY_SCENARIO_ID, GATEWAY_REFERENCE_VERSION)]


def test_knowledge_refs_are_not_evidence() -> None:
    model = sample_model()
    _, err = validate_ai_threat_proposal(model, valid_threat_payload(evidence_refs=["software:fw_verif_skip"]))
    assert err is not None and err.code == "invalid_evidence"
    _, err2 = validate_ai_threat_proposal(
        model, valid_threat_payload(knowledge_refs=["software:fw_verif_skip"])
    )
    assert err2 is not None and err2.code == "invalid_knowledge_ref"


def test_knowledge_ref_must_be_in_context() -> None:
    model = sample_model()
    empty = TropicKnowledgeContext(hits=[])
    _, err = validate_ai_threat_proposal(
        model,
        valid_threat_payload(knowledge_refs=["software:fw_verif_skip"]),
        knowledge_context=empty,
    )
    assert err is not None and err.code == "invalid_knowledge_ref"


def test_invented_and_unknown_still_rejected_with_tropic() -> None:
    spec = load_scenario(GATEWAY_SCENARIO_ID)
    model = build_canonical_model(parse_mermaid(load_architecture_text(spec)), spec.architecture_file)
    enrich_canonical_model(model, run_validation=True)
    context = retrieve_tropic_knowledge(model)
    evidence = model.evidence[0].id
    knowledge_id = tropic_ai_context_from_candidates(model, context).record_ids()[0]
    dma = {
        "framework": "EMB3D",
        "category": "peripheral_bus",
        "title": "DMA attack",
        "description": "DMA threat from TROPIC context.",
        "target": "dma_controller",
        "confidence": 0.2,
        "assumptions": [],
        "rationale": "External knowledge mentioned a bus attack.",
        "evidence_refs": [evidence],
        "knowledge_refs": [knowledge_id],
    }
    unknown = {
        "framework": "STRIDE",
        "category": "Information Disclosure",
        "title": "Unknown treated as fact",
        "description": "The channel is unencrypted and the interface is unauthenticated.",
        "target": model.components[0].id,
        "confidence": 0.2,
        "assumptions": [],
        "rationale": "escalate to kernel",
        "evidence_refs": [evidence],
    }
    provider = MockLLMProvider({"threats": {"proposals": [dma, unknown]}})
    result = run_ai_analysis(model, provider, knowledge_context=context)
    codes = {item.error_code for item in result.rejected_proposals}
    assert "invented_component" in codes
    assert "unknown_semantics" in codes
    assert result.threat_proposals == []


def test_deterministic_counts_unchanged_after_tropic_ai() -> None:
    spec = load_scenario(GATEWAY_SCENARIO_ID)
    model = build_canonical_model(parse_mermaid(load_architecture_text(spec)), spec.architecture_file)
    enrich_canonical_model(model, run_validation=True)
    before = generate_threats(model)
    context = retrieve_tropic_knowledge(model)
    run_ai_analysis(model, MockLLMProvider({}), knowledge_context=context)
    after = generate_threats(model)
    assert [item.id for item in after] == [item.id for item in before]
    assert pipeline_counts(model).model_dump() == GATEWAY_EXPECTED_COUNTS[(GATEWAY_SCENARIO_ID, GATEWAY_REFERENCE_VERSION)]
    assert len(model.attack_trees) == 58
    assert len(model.security_tests) == 117
