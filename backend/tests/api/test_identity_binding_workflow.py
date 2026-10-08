from __future__ import annotations

from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)

HANDLER = """flowchart LR
    Handler[HTTPS Handler]
    Cloud[Cloud]
    Handler --> Cloud
"""

HANDLER_UPDATE = """flowchart LR
    Handler[HTTPS Handler]
    Update[HTTPS Update]
    Cloud[Cloud]
    Handler --> Cloud
    Update --> Cloud
"""

HTTPS = """flowchart LR
    App[HTTPS Application]
    Internet[Internet]
    App --> Internet
"""


def _config(*, bindings: list | None = None, interface_id: str = "handle_request__interface", encrypted: str = "disabled", protocol: str | None = "HTTPS") -> dict:
    interface: dict = {"id": interface_id, "encrypted": encrypted}
    if protocol is not None:
        interface["protocol"] = protocol
    body: dict = {"interfaces": [interface]}
    if bindings is not None:
        body["identity_bindings"] = bindings
    return body


def _binding(arch: str = "Handler__interface", impl: str = "handle_request__interface") -> dict:
    return {
        "architecture_entity_id": arch,
        "implementation_entity_id": impl,
        "implementation_kind": "interface",
    }


def _post_drift(intended: str, configuration: dict) -> dict:
    response = client.post(
        "/api/drift",
        json={
            "intended_text": intended,
            "observed_artifact_type": "configuration",
            "observed_configuration": configuration,
            "observed_source_type": "configuration",
        },
    )
    assert response.status_code == 200, response.text
    return response.json()


def _post_project(intended: str, configuration: dict) -> dict:
    response = client.post(
        "/api/project/analyze",
        json={
            "intended_text": intended,
            "observed_configuration": configuration,
            "observed_source_type": "configuration",
        },
    )
    assert response.status_code == 200, response.text
    return response.json()


def test_no_binding_leaves_handler_unmatched() -> None:
    body = _post_drift(HANDLER, _config())
    assert body["finding_count"] == 0


def test_valid_binding_produces_encryption_drift_through_drift_api() -> None:
    body = _post_drift(HANDLER, _config(bindings=[_binding()]))
    assert body["finding_count"] == 1
    finding = body["findings"][0]
    assert finding["property_name"] == "encryption"
    assert finding["expected"] == "enabled"
    assert finding["observed"] == "disabled"
    assert finding["architecture_entity_id"] == "Handler__interface"
    assert finding["implementation_entity_id"] == "handle_request__interface"
    assert finding["identity_binding_id"]
    assert finding["identity_binding_evidence_ids"]
    assert finding["architecture_evidence_id"]
    assert finding["implementation_evidence_id"].startswith("cfg_")
    assert finding["confidence"] <= 0.5
    assert finding["status"] == "candidate"


def test_valid_binding_through_project_analyze() -> None:
    body = _post_project(HANDLER, _config(bindings=[_binding()]))
    assert body["drift_enabled"] is True
    assert body["drift_finding_count"] == 1
    finding = body["drift_findings"][0]
    assert finding["identity_binding_id"]
    assert finding["architecture_entity_id"] == "Handler__interface"
    assert finding["implementation_entity_id"] == "handle_request__interface"
    assert body["analysis"]["attack_surfaces"]
    assert body["analysis"]["threats"]


def test_unresolved_implementation_no_drift() -> None:
    body = _post_drift(HANDLER, _config(bindings=[_binding(impl="missing")]))
    assert body["finding_count"] == 0


def test_unresolved_architecture_no_drift() -> None:
    body = _post_drift(HANDLER, _config(bindings=[_binding(arch="NoSuch__interface")]))
    assert body["finding_count"] == 0


def test_one_to_many_ambiguous_no_drift() -> None:
    configuration = {
        "interfaces": [
            {"id": "handle_request__interface", "protocol": "HTTPS", "encrypted": "disabled"},
            {"id": "other__interface", "protocol": "HTTPS", "encrypted": "disabled"},
        ],
        "identity_bindings": [
            _binding(),
            _binding(impl="other__interface"),
        ],
    }
    assert _post_drift(HANDLER, configuration)["finding_count"] == 0


def test_many_to_one_ambiguous_no_drift() -> None:
    configuration = _config(
        bindings=[
            _binding(),
            _binding(arch="Update__interface"),
        ]
    )
    assert _post_drift(HANDLER_UPDATE, configuration)["finding_count"] == 0


def test_conflicting_binding_preserves_l1() -> None:
    configuration = {
        "interfaces": [
            {"id": "App__interface", "protocol": "HTTP", "encrypted": "disabled"},
            {"id": "other__interface", "protocol": "HTTPS", "encrypted": "disabled"},
        ],
        "identity_bindings": [_binding(arch="App__interface", impl="other__interface")],
    }
    body = _post_drift(HTTPS, configuration)
    assert body["finding_count"] == 2
    for finding in body["findings"]:
        assert finding["identity_binding_id"] is None
        assert finding["entity_id"] == "App__interface"


def test_unknown_observed_no_drift() -> None:
    body = _post_drift(HANDLER, _config(bindings=[_binding()], encrypted="unknown"))
    assert body["finding_count"] == 0


def test_unknown_expected_no_drift() -> None:
    mermaid = """flowchart LR
    Handler[Handler Service]
    Cloud[Cloud]
    Handler --> Cloud
"""
    body = _post_drift(mermaid, _config(bindings=[_binding()], protocol=None, encrypted="disabled"))
    names = [item["property_name"] for item in body["findings"]]
    assert "encryption" not in names


def test_matching_property_no_drift() -> None:
    body = _post_drift(HANDLER, _config(bindings=[_binding()], encrypted="enabled"))
    assert body["finding_count"] == 0
