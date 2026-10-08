from pathlib import Path

from app.extraction.mermaid import parse_mermaid
from app.extraction.semantic import build_canonical_model
from app.model.enums import SecurityStatus, TestStatus
from app.security.attack_surface import detect_attack_surfaces
from app.security.attack_tree import generate_attack_trees
from app.security.testing import generate_security_tests
from app.security.threats import generate_threats
from app.security.validation import execute_security_tests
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


def test_gateway_validation_is_inconclusive_for_unknown_properties() -> None:
    ir = parse_mermaid(_gateway_text())
    model = build_canonical_model(ir, "connected_sensor_gateway.mmd")
    model.attack_surfaces = detect_attack_surfaces(model)
    model.threats = generate_threats(model)
    model.attack_trees = generate_attack_trees(model)
    tests = generate_security_tests(model)
    results = execute_security_tests(model, tests)
    assert len(results) == len(tests)
    assert all(item.status is TestStatus.not_run for item in tests)
    by_id = {item.id: item for item in results}
    assert all(f"result_{spec.id}" in by_id for spec in tests)
    assert all(item.evidence for item in results)
    assert not any(item.status is TestStatus.error for item in results)

    mqtt_ifaces = [item for item in model.interfaces if item.protocol == "MQTT"]
    assert mqtt_ifaces
    assert all(item.authenticated is SecurityStatus.unknown for item in mqtt_ifaces)
    assert all(item.encrypted is SecurityStatus.unknown for item in mqtt_ifaces)

    mqtt_tests = [item for item in tests if item.target == "MQTT"]
    mqtt_results = [by_id[f"result_{item.id}"] for item in mqtt_tests]
    assert mqtt_results
    assert all(item.status is TestStatus.inconclusive for item in mqtt_results)
    assert not any(item.status in {TestStatus.passed, TestStatus.failed} for item in mqtt_results)

    auth = next(item for item in mqtt_tests if "requires authentication" in item.objective.lower())
    assert by_id[f"result_{auth.id}"].status is TestStatus.inconclusive
    conf = next(item for item in mqtt_tests if "confidentiality" in item.objective.lower())
    assert by_id[f"result_{conf.id}"].status is TestStatus.inconclusive
    fw = next(item for item in tests if "unsigned" in item.objective.lower())
    assert by_id[f"result_{fw.id}"].status is TestStatus.inconclusive
