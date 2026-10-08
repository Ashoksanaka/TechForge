from pathlib import Path

from app.extraction.mermaid import parse_mermaid
from app.extraction.semantic import build_canonical_model
from app.model.enums import AttackNodeType, LogicType, ThreatFramework
from app.security.attack_surface import detect_attack_surfaces
from app.security.attack_tree import generate_attack_trees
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


def test_gateway_attack_trees() -> None:
    ir = parse_mermaid(_gateway_text())
    model = build_canonical_model(ir, "connected_sensor_gateway.mmd")
    model.attack_surfaces = detect_attack_surfaces(model)
    model.threats = generate_threats(model)
    trees = generate_attack_trees(model)
    assert len(trees) == len({item.id for item in model.threats})
    by_threat = {tree.threat: tree for tree in trees}

    mqtt_spoof = next(
        item
        for item in model.threats
        if item.target == "MQTT"
        and item.category == "Spoofing"
        and item.framework is ThreatFramework.STRIDE
    )
    spoof_root = next(node for node in by_threat[mqtt_spoof.id].nodes if node.id == by_threat[mqtt_spoof.id].root_goal)
    assert spoof_root.type is AttackNodeType.goal
    assert spoof_root.logic is LogicType.OR

    mqtt_tamper = next(
        item
        for item in model.threats
        if item.target == "MQTT"
        and item.category == "Tampering"
        and item.framework is ThreatFramework.STRIDE
    )
    tamper_root = next(
        node for node in by_threat[mqtt_tamper.id].nodes if node.id == by_threat[mqtt_tamper.id].root_goal
    )
    assert tamper_root.logic is LogicType.AND

    assert any(item.category == "Information Disclosure" and item.target == "MQTT" for item in model.threats)
    assert any(item.category == "Denial of Service" and item.target == "MQTT" for item in model.threats)
    assert any(item.category == "jtag" for item in model.threats)
    assert any(item.category == "uart" for item in model.threats)
    assert any(item.category == "peripheral_bus" for item in model.threats)
    assert any(item.category == "firmware_update" for item in model.threats)
    assert any(item.category == "firmware_storage" for item in model.threats)

    for tree in trees:
        root = next(node for node in tree.nodes if node.id == tree.root_goal)
        assert root.type is AttackNodeType.goal
        assert 2 <= len(root.children) <= 5
        assert all(node.evidence for node in tree.nodes)
        assert tree.feasibility_score == 0.0
        assert tree.id.startswith("tree_")
