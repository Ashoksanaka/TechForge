from __future__ import annotations

import inspect

from fastapi.testclient import TestClient

from app.api.routes import drift as drift_route
from app.api.services import drift as drift_service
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

HTTP_OTHER_ID = """flowchart LR
    Svc[HTTP Application]
    Internet[Internet]
    Svc --> Internet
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


def _payload(
    intended: str = HTTPS,
    observed: str = HTTP,
    **kwargs,
) -> dict:
    body = {"intended_text": intended, "observed_text": observed}
    body.update(kwargs)
    return body


def test_valid_request_returns_200() -> None:
    response = client.post("/api/drift", json=_payload())
    assert response.status_code == 200
    body = response.json()
    assert "findings" in body
    assert "canonical_model" not in body
    assert "vulnerabilities" not in body


def test_https_vs_http_two_findings() -> None:
    response = client.post("/api/drift", json=_payload())
    assert response.status_code == 200
    body = response.json()
    names = sorted(item["property_name"] for item in body["findings"])
    assert names == ["encryption", "protocol"]
    assert all(item["entity_id"] == "App__interface" for item in body["findings"])
    by_name = {item["property_name"]: item for item in body["findings"]}
    assert by_name["protocol"]["expected"] == "HTTPS"
    assert by_name["protocol"]["observed"] == "HTTP"
    assert by_name["encryption"]["expected"] == "enabled"
    assert by_name["encryption"]["observed"] == "disabled"
    assert body["finding_count"] == 2


def test_matching_models_have_zero_findings() -> None:
    response = client.post("/api/drift", json=_payload(HTTPS, HTTPS))
    assert response.status_code == 200
    assert response.json()["finding_count"] == 0
    assert response.json()["findings"] == []


def test_different_ids_do_not_fuzzy_match() -> None:
    response = client.post("/api/drift", json=_payload(HTTPS, HTTP_OTHER_ID))
    assert response.status_code == 200
    assert response.json()["finding_count"] == 0


def test_unknown_mqtt_properties_do_not_produce_findings() -> None:
    response = client.post("/api/drift", json=_payload(MQTT, MQTT))
    assert response.status_code == 200
    assert response.json()["finding_count"] == 0


def test_architecture_source_type_rejected() -> None:
    response = client.post(
        "/api/drift",
        json=_payload(observed_source_type="architecture"),
    )
    assert response.status_code == 422


def test_configuration_and_source_code_accepted() -> None:
    for source in ("configuration", "source_code"):
        response = client.post(
            "/api/drift",
            json=_payload(observed_source_type=source),
        )
        assert response.status_code == 200, source
        assert response.json()["finding_count"] == 2


def test_empty_intended_rejected() -> None:
    empty = client.post("/api/drift", json=_payload(intended=""))
    assert empty.status_code in {400, 422}
    whitespace = client.post("/api/drift", json=_payload(intended="   "))
    assert whitespace.status_code == 400
    assert whitespace.json()["error"]["code"] == "empty_intended"


def test_empty_observed_rejected() -> None:
    empty = client.post("/api/drift", json=_payload(observed=""))
    assert empty.status_code in {400, 422}
    whitespace = client.post("/api/drift", json=_payload(observed="   "))
    assert whitespace.status_code == 400
    assert whitespace.json()["error"]["code"] == "empty_observed"


def test_malformed_mermaid_rejected() -> None:
    response = client.post("/api/drift", json=_payload(intended="not a flowchart", observed=HTTP))
    assert response.status_code == 400
    assert "error" in response.json()
    assert response.json()["error"]["code"]


def test_analyze_still_works() -> None:
    response = client.post("/api/analyze", json={"architecture": ANALYZE_SIMPLE})
    assert response.status_code == 200
    assert response.json()["canonical_model"]["system"]["id"]


def test_finding_count_matches_findings() -> None:
    response = client.post("/api/drift", json=_payload())
    body = response.json()
    assert body["finding_count"] == len(body["findings"])
    assert body["intended_component_count"] >= 1
    assert body["observed_component_count"] >= 1
    assert body["intended_interface_count"] >= 1
    assert body["observed_interface_count"] >= 1


def test_route_and_service_do_not_import_providers() -> None:
    for module in (drift_route, drift_service):
        source = inspect.getsource(module)
        assert "gemini" not in source.lower()
        assert "nvidia" not in source.lower()
        assert "httpx" not in source.lower()
        assert "LLMProvider" not in source
        assert "run_ai" not in source


def _config_payload(configuration: dict, **kwargs) -> dict:
    body = {
        "intended_text": HTTPS,
        "observed_artifact_type": "configuration",
        "observed_configuration": configuration,
        "observed_source_type": "configuration",
    }
    body.update(kwargs)
    return body


def test_configuration_artifact_returns_200() -> None:
    response = client.post(
        "/api/drift",
        json=_config_payload(
            {"interfaces": [{"id": "App__interface", "protocol": "HTTP", "encrypted": "disabled"}]}
        ),
    )
    assert response.status_code == 200
    assert "canonical_model" not in response.json()


def test_https_mermaid_vs_http_configuration() -> None:
    response = client.post(
        "/api/drift",
        json=_config_payload(
            {"interfaces": [{"id": "App__interface", "protocol": "HTTP", "encrypted": "disabled"}]}
        ),
    )
    assert response.status_code == 200
    body = response.json()
    assert body["finding_count"] == 2
    by_name = {item["property_name"]: item for item in body["findings"]}
    assert by_name["protocol"]["expected"] == "HTTPS"
    assert by_name["protocol"]["observed"] == "HTTP"
    assert by_name["encryption"]["expected"] == "enabled"
    assert by_name["encryption"]["observed"] == "disabled"
    for item in body["findings"]:
        assert item["architecture_evidence_id"].startswith("ev_")
        assert item["implementation_evidence_id"].startswith("cfg_")
        assert item["architecture_evidence"]["source_type"] == "architecture"
        assert item["implementation_evidence"]["source_type"] == "configuration"
        assert item["architecture_evidence"]["evidence_id"] == item["architecture_evidence_id"]
        assert item["implementation_evidence"]["evidence_id"] == item["implementation_evidence_id"]
        assert item["implementation_evidence"]["excerpt"] is None
        assert item["property_name"] in item["reason"]
        assert item["expected"] in item["reason"]
        assert item["observed"] in item["reason"]


def test_matching_https_configuration_has_zero_findings() -> None:
    response = client.post(
        "/api/drift",
        json=_config_payload(
            {"interfaces": [{"id": "App__interface", "protocol": "HTTPS", "encrypted": "enabled"}]}
        ),
    )
    assert response.status_code == 200
    assert response.json()["finding_count"] == 0


def test_missing_configuration_property_is_not_drift() -> None:
    response = client.post(
        "/api/drift",
        json=_config_payload({"interfaces": [{"id": "App__interface", "protocol": "HTTPS"}]}),
    )
    assert response.status_code == 200
    names = [item["property_name"] for item in response.json()["findings"]]
    assert "encryption" not in names


def test_unknown_configuration_property_is_not_drift() -> None:
    response = client.post(
        "/api/drift",
        json=_config_payload(
            {
                "interfaces": [
                    {"id": "App__interface", "protocol": "HTTPS", "encrypted": "unknown"}
                ]
            }
        ),
    )
    assert response.status_code == 200
    names = [item["property_name"] for item in response.json()["findings"]]
    assert "encryption" not in names


def test_unknown_configuration_fields_rejected() -> None:
    response = client.post(
        "/api/drift",
        json=_config_payload({"interfaces": [{"id": "App__interface", "port": 80}]}),
    )
    assert response.status_code == 422


def test_invalid_configuration_enum_rejected() -> None:
    response = client.post(
        "/api/drift",
        json=_config_payload({"interfaces": [{"id": "App__interface", "encrypted": "maybe"}]}),
    )
    assert response.status_code == 422


def test_configuration_rejects_source_code() -> None:
    response = client.post(
        "/api/drift",
        json=_config_payload(
            {"interfaces": [{"id": "App__interface", "protocol": "HTTP"}]},
            observed_source_type="source_code",
        ),
    )
    assert response.status_code == 422


def test_configuration_rejects_architecture_source_type() -> None:
    response = client.post(
        "/api/drift",
        json=_config_payload(
            {"interfaces": [{"id": "App__interface", "protocol": "HTTP"}]},
            observed_source_type="architecture",
        ),
    )
    assert response.status_code == 422


def test_invalid_artifact_type_rejected() -> None:
    response = client.post("/api/drift", json=_payload(observed_artifact_type="yaml"))
    assert response.status_code == 422


def test_empty_configuration_does_not_invent_entities() -> None:
    response = client.post("/api/drift", json=_config_payload({}))
    assert response.status_code == 200
    body = response.json()
    assert body["finding_count"] == 0
    assert body["observed_component_count"] == 0
    assert body["observed_interface_count"] == 0
    assert body["observed_datastore_count"] == 0


def test_mermaid_observed_evidence_resolves() -> None:
    response = client.post("/api/drift", json=_payload())
    assert response.status_code == 200
    for item in response.json()["findings"]:
        assert item["architecture_evidence"]["source_type"] == "architecture"
        assert item["implementation_evidence"]["source_type"] == "configuration"
        assert item["architecture_evidence"]["location"] is not None
        assert item["implementation_evidence"]["location"] is not None


def test_source_code_observed_evidence_resolves() -> None:
    response = client.post("/api/drift", json=_payload(observed_source_type="source_code"))
    assert response.status_code == 200
    for item in response.json()["findings"]:
        assert item["implementation_evidence"]["source_type"] == "source_code"


def test_unresolved_evidence_is_not_invented() -> None:
    from app.api.services.analysis import AnalysisError
    from app.api.services.drift import views_for_findings
    from app.model.drift import DriftFinding
    from app.model.enums import ExtractionMethod, SourceType
    from app.model.evidence import Evidence

    finding = DriftFinding(
        id="drift_x_protocol",
        entity_id="x",
        property_name="protocol",
        expected="HTTPS",
        observed="HTTP",
        architecture_evidence_id="missing_arch",
        implementation_evidence_id="missing_impl",
        confidence=0.4,
        reason="Architecture evidence states protocol=HTTPS, while implementation/configuration evidence states protocol=HTTP.",
    )
    catalog = [
        Evidence(
            id="ev_1",
            source_type=SourceType.architecture,
            artifact="a.mmd",
            extraction_method=ExtractionMethod.parser,
            confidence=0.8,
        )
    ]
    try:
        views_for_findings([finding], catalog, catalog)
        raise AssertionError("expected unresolved evidence")
    except AnalysisError as exc:
        assert exc.code == "unresolved_evidence"
        assert exc.status_code == 500
