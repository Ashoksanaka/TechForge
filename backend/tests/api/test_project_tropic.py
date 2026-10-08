from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.api.routes.analysis import get_llm_provider
from app.api.schemas.project import ProjectAnalyzeRequest
from app.api.services.project import analyze_project
from app.evaluation.dataset.loader import load_architecture_text, load_scenario
from app.evaluation.kimi_run import fingerprint
from app.evaluation.project_ai_evaluation import mixed_mock_for
from app.evaluation.project_evaluation import (
    GATEWAY_EXPECTED_COUNTS,
    GATEWAY_REFERENCE_VERSION,
    GATEWAY_SCENARIO_ID,
    pipeline_counts,
)
from app.evaluation.tropic_retrieval_evaluation import GATEWAY_CURRENT_RECORD_IDS
from app.main import app


def _gateway() -> tuple[str, str]:
    spec = load_scenario(GATEWAY_SCENARIO_ID)
    return load_architecture_text(spec), spec.architecture_file


def test_request_forbids_extra_and_defaults_tropic_off() -> None:
    with pytest.raises(ValidationError):
        ProjectAnalyzeRequest(intended_text="flowchart LR\nA[A]\nB[B]\nA --> B", extra_field="no")  # type: ignore[call-arg]
    req = ProjectAnalyzeRequest(intended_text="flowchart LR\nA[A]\nB[B]\nA --> B")
    assert req.use_tropic_knowledge is False
    assert req.run_ai is False


def test_tropic_flag_ignored_without_ai() -> None:
    text, name = _gateway()
    result = analyze_project(text, intended_artifact_name=name, run_ai=False, use_tropic_knowledge=True)
    assert result.ai_enabled is False
    assert result.tropic_knowledge.tropic_knowledge_enabled is False
    assert result.tropic_knowledge.context_record_ids == []


def test_tropic_disabled_ai_has_no_context() -> None:
    text, name = _gateway()
    baseline = analyze_project(text, intended_artifact_name=name, run_ai=False)
    llm = mixed_mock_for(baseline.analysis)
    result = analyze_project(text, intended_artifact_name=name, run_ai=True, llm=llm)
    assert result.tropic_knowledge.tropic_knowledge_enabled is False
    assert all("tropic_knowledge" not in user for _task, user in llm.calls)
    assert result.ai_enabled is True


def test_gateway_tropic_enabled_filters_to_seven() -> None:
    text, name = _gateway()
    baseline = analyze_project(text, intended_artifact_name=name, run_ai=False)
    before = fingerprint(baseline.analysis)
    llm = mixed_mock_for(baseline.analysis)
    result = analyze_project(text, intended_artifact_name=name, run_ai=True, use_tropic_knowledge=True, llm=llm)
    tropic = result.tropic_knowledge
    assert tropic.tropic_knowledge_enabled is True
    assert tropic.candidate_count == 12
    assert tropic.applicable_count == 7
    assert tropic.direct_count == 4
    assert tropic.conditional_count == 3
    assert tropic.excluded_not_relevant_count == 5
    assert tropic.unresolved_count == 0
    prompt = json.loads(llm.calls[0][1])["tropic_knowledge"]["external_knowledge"]
    prompt_ids = [item["record_id"] for item in prompt]
    assert prompt_ids == tropic.context_record_ids
    assert set(prompt_ids) <= set(GATEWAY_CURRENT_RECORD_IDS)
    for record_id in ("fido:sca_deb", "fido:sca_i2c", "fido:sca_sk_fi", "fido:sca_sk_microecc", "software:bus_contention"):
        assert record_id not in prompt_ids
    assert {item["classification"] for item in prompt} <= {"direct", "conditional"}
    assert fingerprint(result.analysis) == before
    assert pipeline_counts(result.analysis).model_dump() == GATEWAY_EXPECTED_COUNTS[(GATEWAY_SCENARIO_ID, GATEWAY_REFERENCE_VERSION)]


def test_http_tropic_opt_in() -> None:
    text, name = _gateway()
    baseline = analyze_project(text, intended_artifact_name=name)
    app.dependency_overrides[get_llm_provider] = lambda: mixed_mock_for(baseline.analysis)
    client = TestClient(app)
    try:
        response = client.post(
            "/api/project/analyze",
            json={
                "intended_text": text,
                "intended_artifact_name": name,
                "run_ai": True,
                "use_tropic_knowledge": True,
            },
        )
    finally:
        app.dependency_overrides.clear()
    assert response.status_code == 200
    body = response.json()
    assert body["tropic_knowledge"]["tropic_knowledge_enabled"] is True
    assert body["tropic_knowledge"]["candidate_count"] == 12
    assert body["tropic_knowledge"]["applicable_count"] == 7
    assert "software:bus_contention" not in body["tropic_knowledge"]["context_record_ids"]
    assert len(body["analysis"]["threats"]) == 58
