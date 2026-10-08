from pathlib import Path

from app.extraction.mermaid import parse_mermaid
from app.extraction.semantic import build_canonical_model
from app.model.enums import ExposureLevel, InterfaceType, SecurityStatus
from app.security.attack_surface import detect_attack_surfaces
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


def test_connected_sensor_gateway_attack_surfaces() -> None:
    ir = parse_mermaid(_gateway_text())
    model = build_canonical_model(ir, "connected_sensor_gateway.mmd")
    surfaces = detect_attack_surfaces(model)
    rule_ids = {item.id.split("_", 2)[1] for item in surfaces}

    mqtt = next(item for item in surfaces if item.protocol == "MQTT" and item.id.startswith("as_AS-001_"))
    assert mqtt.category is InterfaceType.network
    assert mqtt.exposure is ExposureLevel.external
    assert mqtt.authentication is SecurityStatus.unknown
    assert mqtt.encryption is SecurityStatus.unknown

    assert any(item.id.startswith("as_AS-004_") and item.protocol == "MQTT" for item in surfaces)
    assert any(item.id.startswith("as_AS-008_") for item in surfaces)
    assert any(item.id.startswith("as_AS-009_") for item in surfaces)
    assert any(item.id.startswith("as_AS-011_") and item.protocol == "SPI/I2C" for item in surfaces)
    assert any(item.id.startswith("as_AS-015_") for item in surfaces)
    assert any(item.id.startswith("as_AS-017_") for item in surfaces)
    assert "AS-019" not in rule_ids

    for item in surfaces:
        assert item.evidence
        assert item.id.startswith("as_AS-")
