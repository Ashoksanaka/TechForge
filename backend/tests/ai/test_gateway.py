from pathlib import Path

from app.ai.provider import MockLLMProvider
from app.ai.reasoning import run_ai_analysis
from app.extraction.mermaid import parse_mermaid
from app.extraction.semantic import build_canonical_model
from app.security.attack_surface import detect_attack_surfaces
from app.security.attack_tree import generate_attack_trees
from app.security.testing import generate_security_tests
from app.security.threats import generate_threats
from tests.extraction.mermaid.test_connected_sensor_gateway import GATEWAY_MERMAID


def _gateway_text() -> str:
    example = (
        Path(__file__).resolve().parents[3]
        / "examples"
        / "architectures"
        / "connected_sensor_gateway.mmd"
    )
    if example.is_file():
        return example.read_text()
    return GATEWAY_MERMAID


def test_gateway_ai_with_mock_provider() -> None:
    ir = parse_mermaid(_gateway_text())
    model = build_canonical_model(ir, "connected_sensor_gateway.mmd")
    model.attack_surfaces = detect_attack_surfaces(model)
    model.threats = generate_threats(model)
    model.attack_trees = generate_attack_trees(model)
    model.security_tests = generate_security_tests(model)
    evidence_id = model.evidence[0].id
    mqtt = next(item.id for item in model.components if item.id == "MQTT")
    surface = next(item.id for item in model.attack_surfaces if item.protocol == "MQTT")
    threat_id = next(item.id for item in model.threats if item.target == "MQTT")
    baseline_threats = [item.id for item in model.threats]
    provider = MockLLMProvider(
        {
            "threats": {
                "proposals": [
                    {
                        "framework": "STRIDE",
                        "category": "Tampering",
                        "title": "MQTT input influencing firmware update",
                        "description": "External MQTT messages and firmware update may interact. This is an inference requiring validation, not a confirmed vulnerability.",
                        "target": mqtt,
                        "attack_surface": surface,
                        "confidence": 0.35,
                        "assumptions": ["Firmware authenticity requires validation."],
                        "rationale": "FACT: MQTT and Update exist. INFERENCE: a cross-path may exist. ASSUMPTION: update controls are unknown.",
                        "evidence_refs": [evidence_id],
                    }
                ]
            },
            "paths": {
                "proposals": [
                    {
                        "threat": threat_id,
                        "goal": "Pivot from MQTT toward firmware update",
                        "steps": ["Reach MQTT", "Influence update manager"],
                        "logic": "AND",
                        "assumptions": ["No confirmed authenticity property is recorded."],
                        "evidence_refs": [evidence_id],
                    }
                ]
            },
            "tests": {
                "proposals": [
                    {
                        "threat": threat_id,
                        "type": "property",
                        "target": mqtt,
                        "objective": "Verify whether MQTT-originated update-related messages are authorized independently of the firmware image.",
                        "expected_behavior": "Unauthorized update-related MQTT requests are rejected if an authorization property exists; otherwise the gap is recorded.",
                        "rationale": "Adds a cross-surface check not covered as a dedicated objective.",
                        "evidence_refs": [evidence_id],
                    }
                ]
            },
        }
    )
    result = run_ai_analysis(model, provider)
    assert result.errors == []
    assert len(result.threat_proposals) == 1
    assert len(result.attack_path_proposals) == 1
    assert len(result.test_proposals) == 1
    assert [item.id for item in model.threats] == baseline_threats
    assert result.threat_proposals[0].title == "MQTT input influencing firmware update"
    assert "MQTT input influencing firmware update" not in {item.title for item in model.threats}
