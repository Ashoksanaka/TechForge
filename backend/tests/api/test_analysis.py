from pathlib import Path

from fastapi.testclient import TestClient

from app.ai.provider import MockLLMProvider, StructuredGeneration
from app.api.routes.analysis import get_llm_provider
from app.api.schemas.analysis import AnalyzeRequest
from app.api.services.analysis import run_analysis
from app.evaluation.dataset.mocks import mock_provider_for
from app.main import app
from app.model.canonical import CanonicalModel

client = TestClient(app)

GATEWAY = Path("app/evaluation/dataset/architectures/connected_sensor_gateway.mmd").read_text()
SIMPLE = """flowchart LR
A[Client]
B[HTTPS API]
A -->|HTTPS| B
"""


def test_empty_and_malformed_rejected() -> None:
    empty = client.post("/api/analyze", json={"architecture": "   "})
    assert empty.status_code == 400
    assert empty.json()["error"]["code"] == "empty_architecture"
    bad = client.post("/api/analyze", json={"architecture": "not a flowchart"})
    assert bad.status_code == 400
    assert "error" in bad.json()
    extra = client.post("/api/analyze", json={"architecture": SIMPLE, "architecture_file": "/etc/passwd"})
    assert extra.status_code == 422


def test_simple_mermaid_structure() -> None:
    response = client.post("/api/analyze", json={"architecture": SIMPLE, "artifact_name": "t.mmd"})
    assert response.status_code == 200
    body = response.json()
    assert body["canonical_model"]["system"]["id"]
    assert body["attack_surfaces"]
    assert body["threats"]
    assert body["attack_trees"]
    assert body["security_tests"]
    assert body["test_results"] == []
    assert body["ai_analysis"] is None
    assert body["evaluation"] is None
    ids = {item["id"] for item in body["canonical_model"]["evidence"]}
    for threat in body["threats"]:
        assert set(threat["evidence"]) <= ids


def test_gateway_deterministic_counts() -> None:
    response = client.post(
        "/api/analyze",
        json={"architecture": GATEWAY, "artifact_name": "connected_sensor_gateway.mmd"},
    )
    assert response.status_code == 200
    body = response.json()
    assert len(body["attack_surfaces"]) == 15
    assert len(body["threats"]) == 58
    assert len(body["attack_trees"]) == 58
    assert len(body["security_tests"]) == 117
    assert body["test_results"] == []
    assert body["ai_analysis"] is None
    assert all(item["status"] == "not_run" for item in body["security_tests"])
    CanonicalModel.model_validate(body["canonical_model"])


def test_validation_when_requested() -> None:
    response = client.post("/api/analyze", json={"architecture": SIMPLE, "run_validation": True})
    assert response.status_code == 200
    body = response.json()
    assert body["test_results"]
    assert len(body["test_results"]) == len(body["security_tests"])
    assert all(item["status"] != "running" for item in body["test_results"])


def test_ai_mock_stays_separate() -> None:
    def override() -> MockLLMProvider:
        baseline_model = run_analysis(AnalyzeRequest(architecture=GATEWAY)).canonical_model
        return mock_provider_for("connected_sensor_gateway", baseline_model)

    app.dependency_overrides[get_llm_provider] = override
    try:
        baseline = client.post("/api/analyze", json={"architecture": GATEWAY}).json()
        response = client.post("/api/analyze", json={"architecture": GATEWAY, "run_ai": True})
        assert response.status_code == 200
        body = response.json()
        assert [t["id"] for t in body["threats"]] == [t["id"] for t in baseline["threats"]]
        assert body["ai_analysis"] is not None
        assert body["ai_analysis"]["threat_proposals"]
        det_titles = {t["title"] for t in body["threats"]}
        ai_titles = {p["title"] for p in body["ai_analysis"]["threat_proposals"]}
        assert ai_titles.isdisjoint(det_titles)
        assert body["canonical_model"]["threats"] == body["threats"]
    finally:
        app.dependency_overrides.clear()


def test_ai_provider_failure_keeps_baseline() -> None:
    failed = StructuredGeneration(
        ok=False,
        error_code="provider_unavailable",
        error_message="NVIDIA_API_KEY is not set.",
        provider="nvidia",
        model="moonshotai/kimi-k3",
    )

    def override() -> MockLLMProvider:
        return MockLLMProvider({"threats": failed, "paths": failed, "tests": failed})

    app.dependency_overrides[get_llm_provider] = override
    try:
        response = client.post("/api/analyze", json={"architecture": SIMPLE, "run_ai": True, "run_evaluation": True})
        assert response.status_code == 200
        body = response.json()
        assert body["threats"]
        assert body["ai_analysis"]["errors"]
        assert body["evaluation"] is not None
        assert body["evaluation"]["provider_available"] is False
    finally:
        app.dependency_overrides.clear()
