from __future__ import annotations

import inspect
import json

from app.api.routes.analysis import get_llm_provider
from app.evaluation import project_evaluation as project_eval_module
from app.evaluation.project_ai_evaluation import (
    evaluate_project_ai_failure,
    evaluate_project_ai_mock,
    mixed_mock_for,
)
from app.evaluation.project_evaluation import (
    GATEWAY_EXPECTED_COUNTS,
    GATEWAY_REFERENCE_VERSION,
    GATEWAY_SCENARIO_ID,
    evaluate_project_scenario,
    list_project_eval_cases,
    pipeline_counts,
)
from app.main import app
from fastapi.testclient import TestClient

from app.api.services.project import analyze_project
from app.evaluation.dataset.loader import load_architecture_text, load_scenario
from app.evaluation.kimi_run import fingerprint


def _gateway() -> tuple[str, str]:
    spec = load_scenario(GATEWAY_SCENARIO_ID)
    return load_architecture_text(spec), spec.architecture_file


def test_run_ai_false_deterministic_unchanged() -> None:
    text, name = _gateway()
    off = analyze_project(text, intended_artifact_name=name, run_ai=False)
    default = analyze_project(text, intended_artifact_name=name)
    assert fingerprint(off.analysis) == fingerprint(default.analysis)
    assert pipeline_counts(off.analysis).model_dump() == GATEWAY_EXPECTED_COUNTS[
        (GATEWAY_SCENARIO_ID, GATEWAY_REFERENCE_VERSION)
    ]
    assert off.ai_enabled is False
    assert off.ai_output_status is None


def test_mock_ai_proposals_are_separate() -> None:
    text, name = _gateway()
    baseline = analyze_project(text, intended_artifact_name=name, run_ai=False)
    result = analyze_project(text, intended_artifact_name=name, run_ai=True, llm=mixed_mock_for(baseline.analysis))
    assert result.ai_enabled is True
    assert result.ai_output_status == "evaluated"
    assert result.ai_proposals is not None
    assert result.ai_proposals.threat_proposals
    assert result.ai_proposals.attack_path_proposals
    assert result.ai_proposals.test_proposals
    titles = {item.title for item in result.analysis.threats}
    assert all(item.title not in titles for item in result.ai_proposals.threat_proposals)
    assert pipeline_counts(result.analysis).model_dump() == pipeline_counts(baseline.analysis).model_dump()
    assert fingerprint(result.analysis) == fingerprint(baseline.analysis)


def test_invalid_and_invented_and_unknown_and_dangerous_rejected() -> None:
    report = evaluate_project_ai_mock()
    assert report.passed
    codes = set(report.rejected_codes)
    assert "invalid_evidence" in codes
    assert "invented_component" in codes
    assert "unknown_semantics" in codes
    assert "dangerous_test" in codes
    assert "invalid_status" in codes


def test_provider_failure_is_not_quality_failure() -> None:
    report = evaluate_project_ai_failure()
    assert report.passed
    assert report.ai_output_status == "provider_failed"
    assert report.accepted_threats == 0
    assert report.deterministic_counts_match


def test_repeatability_and_no_secrets() -> None:
    report = evaluate_project_ai_mock()
    assert report.repeatable
    assert report.secrets_absent
    text = json.dumps(report.model_dump(mode="json")).lower()
    assert "accurac" not in text
    assert "bearer " not in text


def test_http_mock_ai_stays_on_response_root() -> None:
    text, name = _gateway()
    baseline = analyze_project(text, intended_artifact_name=name)
    app.dependency_overrides[get_llm_provider] = lambda: mixed_mock_for(baseline.analysis)
    client = TestClient(app)
    try:
        response = client.post(
            "/api/project/analyze",
            json={"intended_text": text, "intended_artifact_name": name, "run_ai": True},
        )
    finally:
        app.dependency_overrides.clear()
    assert response.status_code == 200
    body = response.json()
    assert body["ai_enabled"] is True
    assert body["ai_proposals"]["threat_proposals"]
    threat_ids = {item["id"] for item in body["analysis"]["threats"]}
    assert len(threat_ids) == 58
    assert "ai_analysis" not in body["analysis"]


def test_existing_project_evaluation_still_passes() -> None:
    for case_id in list_project_eval_cases():
        assert evaluate_project_scenario(case_id).passed


def test_project_evaluation_module_still_has_no_llm_imports() -> None:
    source = inspect.getsource(project_eval_module)
    assert "gemini" not in source.lower()
    assert "nvidia" not in source.lower()
    assert "httpx" not in source.lower()
    assert "provider" not in source.lower()
