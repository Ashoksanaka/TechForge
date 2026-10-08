from __future__ import annotations

import inspect

from fastapi.testclient import TestClient

from app.api.routes import project as project_route
from app.api.schemas import project as project_schema
from app.api.services import project as project_service
from app.main import app

client = TestClient(app)

HTTPS = """flowchart LR
    App[HTTPS Application]
    Internet[Internet]
    App --> Internet
"""

HTTP = """flowchart LR
    App[HTTP Application]
    Internet[Internet]
    App --> Internet
"""

MQTT = """flowchart LR
    App[MQTT Service]
    Internet[Internet]
    App --> Internet
"""

ANALYZE_SIMPLE = """flowchart LR
A[Client]
B[HTTPS API]
A -->|HTTPS| B
"""

ENDPOINT = "/api/project/analyze"


def _http_config() -> dict:
    return {
        "interfaces": [
            {
                "id": "App__interface",
                "protocol": "HTTP",
                "encrypted": "disabled",
            }
        ]
    }


def test_analysis_only() -> None:
    response = client.post(ENDPOINT, json={"intended_text": HTTPS})
    assert response.status_code == 200
    body = response.json()
    assert body["drift_enabled"] is False
    assert body["drift_finding_count"] == 0
    assert body["drift_findings"] == []
    assert "canonical_model" in body["analysis"]
    assert "system" in body["analysis"]
    assert "attack_surfaces" in body["analysis"]
    assert "threats" in body["analysis"]
    assert "ai_analysis" not in body["analysis"]
    assert "vulnerability" not in response.text.lower()
    assert body["analysis"]["attack_surfaces"]
    assert body["analysis"]["threats"]
    assert body["analysis"]["attack_trees"]
    assert body["analysis"]["security_tests"]
    assert body["analysis"]["test_results"]
    assert body["ai_enabled"] is False
    assert body["ai_output_status"] is None
    assert body["ai_proposals"] is None
    assert body["ai_rejected_proposals"] == []


def test_mermaid_observed_enables_drift() -> None:
    response = client.post(
        ENDPOINT,
        json={"intended_text": HTTPS, "observed_mermaid_text": HTTP},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["drift_enabled"] is True
    assert body["analysis"]["attack_surfaces"]
    assert body["analysis"]["threats"]


def test_configuration_observed_enables_drift() -> None:
    response = client.post(
        ENDPOINT,
        json={
            "intended_text": HTTPS,
            "observed_configuration": _http_config(),
            "observed_source_type": "configuration",
        },
    )
    assert response.status_code == 200
    body = response.json()
    assert body["drift_enabled"] is True
    assert body["analysis"]["attack_surfaces"]
    assert body["analysis"]["threats"]


def test_https_vs_http_mermaid_two_findings() -> None:
    response = client.post(
        ENDPOINT,
        json={"intended_text": HTTPS, "observed_mermaid_text": HTTP},
    )
    assert response.status_code == 200
    body = response.json()
    names = sorted(item["property_name"] for item in body["drift_findings"])
    assert names == ["encryption", "protocol"]
    assert body["drift_finding_count"] == 2
    assert body["drift_enabled"] is True
    assert body["analysis"]["attack_surfaces"]
    assert body["analysis"]["threats"]


def test_https_vs_http_configuration_two_findings() -> None:
    response = client.post(
        ENDPOINT,
        json={
            "intended_text": HTTPS,
            "observed_configuration": _http_config(),
            "observed_source_type": "configuration",
        },
    )
    assert response.status_code == 200
    body = response.json()
    names = sorted(item["property_name"] for item in body["drift_findings"])
    assert names == ["encryption", "protocol"]
    assert body["drift_finding_count"] == 2


def test_matching_known_properties() -> None:
    response = client.post(
        ENDPOINT,
        json={"intended_text": HTTPS, "observed_mermaid_text": HTTPS},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["drift_enabled"] is True
    assert body["drift_finding_count"] == 0
    assert body["drift_findings"] == []


def test_unknown_observed_property() -> None:
    response = client.post(
        ENDPOINT,
        json={"intended_text": MQTT, "observed_mermaid_text": MQTT},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["drift_enabled"] is True
    assert body["drift_finding_count"] == 0


def test_missing_observed_property() -> None:
    response = client.post(
        ENDPOINT,
        json={
            "intended_text": HTTPS,
            "observed_configuration": {
                "interfaces": [{"id": "App__interface", "protocol": "HTTPS"}]
            },
            "observed_source_type": "configuration",
        },
    )
    assert response.status_code == 200
    body = response.json()
    assert body["drift_enabled"] is True
    assert body["drift_finding_count"] == 0


def test_both_observed_artifacts_rejected() -> None:
    response = client.post(
        ENDPOINT,
        json={
            "intended_text": HTTPS,
            "observed_mermaid_text": HTTP,
            "observed_configuration": _http_config(),
            "observed_source_type": "configuration",
        },
    )
    assert response.status_code == 422


def test_invalid_observed_source_type_rejected() -> None:
    response = client.post(
        ENDPOINT,
        json={
            "intended_text": HTTPS,
            "observed_mermaid_text": HTTP,
            "observed_source_type": "not-a-type",
        },
    )
    assert response.status_code == 422


def test_architecture_observed_source_type_rejected() -> None:
    response = client.post(
        ENDPOINT,
        json={
            "intended_text": HTTPS,
            "observed_mermaid_text": HTTP,
            "observed_source_type": "architecture",
        },
    )
    assert response.status_code == 422


def test_empty_intended_text_rejected() -> None:
    empty = client.post(ENDPOINT, json={"intended_text": ""})
    assert empty.status_code in {400, 422}
    whitespace = client.post(ENDPOINT, json={"intended_text": "   "})
    assert whitespace.status_code == 400
    assert whitespace.json()["error"]["code"] == "empty_intended"


def test_empty_observed_mermaid_rejected() -> None:
    response = client.post(
        ENDPOINT,
        json={"intended_text": HTTPS, "observed_mermaid_text": "   "},
    )
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "empty_observed"


def test_malformed_mermaid_rejected() -> None:
    response = client.post(ENDPOINT, json={"intended_text": "not a flowchart"})
    assert response.status_code == 400
    assert "error" in response.json()


def test_invalid_configuration_rejected() -> None:
    response = client.post(
        ENDPOINT,
        json={
            "intended_text": HTTPS,
            "observed_configuration": {
                "interfaces": [{"id": "App__interface", "extra": "nope"}]
            },
            "observed_source_type": "configuration",
        },
    )
    assert response.status_code == 422


def test_evidence_records_resolve() -> None:
    response = client.post(
        ENDPOINT,
        json={
            "intended_text": HTTPS,
            "observed_configuration": _http_config(),
            "observed_source_type": "configuration",
        },
    )
    assert response.status_code == 200
    findings = response.json()["drift_findings"]
    assert findings
    for item in findings:
        assert item["architecture_evidence"]["source_type"] == "architecture"
        assert item["implementation_evidence"]["source_type"] == "configuration"
        assert item["expected"]
        assert item["observed"]
        assert "evidence" in item["architecture_evidence"] or item["architecture_evidence"]["evidence_id"]


def test_finding_count_matches_list() -> None:
    response = client.post(
        ENDPOINT,
        json={"intended_text": HTTPS, "observed_mermaid_text": HTTP},
    )
    body = response.json()
    assert body["drift_finding_count"] == len(body["drift_findings"])


def test_existing_analyze_and_drift_endpoints_unaffected() -> None:
    analyze = client.post("/api/analyze", json={"architecture": ANALYZE_SIMPLE})
    assert analyze.status_code == 200
    drift = client.post("/api/drift", json={"intended_text": HTTPS, "observed_text": HTTP})
    assert drift.status_code == 200
    assert drift.json()["finding_count"] == 2


def test_new_modules_do_not_import_live_clients() -> None:
    for module in (project_schema, project_service):
        source = inspect.getsource(module)
        assert "gemini" not in source.lower()
        assert "nvidia" not in source.lower()
        assert "httpx" not in source.lower()
    route_source = inspect.getsource(project_route)
    assert "gemini" not in route_source.lower()
    assert "nvidia" not in route_source.lower()
    assert "httpx" not in route_source.lower()
