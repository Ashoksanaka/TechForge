from pathlib import Path

from app.extraction.mermaid import parse_mermaid
from app.extraction.semantic import build_canonical_model
from app.model.enums import TestStatus, ThreatFramework
from app.security.attack_surface import detect_attack_surfaces
from app.security.attack_tree import generate_attack_trees
from app.security.testing import generate_security_tests
from app.security.threats import generate_threats
from tests.extraction.mermaid.test_connected_sensor_gateway import GATEWAY_MERMAID


def _gateway_text() -> str:
    example = (
        Path(__file__).resolve().parents[4]
        / "examples"
        / "architectures"
        / "connected_sensor_gateway.mmd"
    )
    if example.is_file():
        return example.read_text()
    return GATEWAY_MERMAID


def test_gateway_security_tests() -> None:
    ir = parse_mermaid(_gateway_text())
    model = build_canonical_model(ir, "connected_sensor_gateway.mmd")
    model.attack_surfaces = detect_attack_surfaces(model)
    model.threats = generate_threats(model)
    model.attack_trees = generate_attack_trees(model)
    tests = generate_security_tests(model)
    assert tests
    assert all(item.status is TestStatus.not_run for item in tests)
    assert all(item.evidence for item in tests)
    assert all(item.attack_path for item in tests)
    blob = " ".join(item.objective.lower() for item in tests)
    assert "flood until" not in blob
    assert "bypassable" not in blob
    assert "unencrypted" not in blob

    mqtt = [item for item in tests if item.target == "MQTT"]
    mqtt_blob = " ".join(item.objective.lower() for item in mqtt)
    assert "credential" in mqtt_blob or "authentication" in mqtt_blob
    assert "modified" in mqtt_blob
    assert "confidentiality" in mqtt_blob
    assert "resource-limit" in mqtt_blob or "bounded" in mqtt_blob

    assert any("debug-lock" in item.objective.lower() for item in tests)
    assert any("uart" in item.objective.lower() for item in tests)
    assert any("spi/i2c" in item.objective.lower() or "peripheral" in item.objective.lower() for item in tests)
    assert any("firmware" in item.objective.lower() and "rejected" in item.objective.lower() for item in tests)
    assert any("storage" in item.objective.lower() for item in tests)

    tree_ids = {node.id for tree in model.attack_trees for node in tree.nodes}
    assert all(item.attack_path in tree_ids for item in tests)
    assert any(item.framework is ThreatFramework.STRIDE for item in model.threats)
