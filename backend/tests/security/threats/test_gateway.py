from pathlib import Path

from app.extraction.mermaid import parse_mermaid
from app.extraction.semantic import build_canonical_model
from app.model.enums import ThreatFramework, ThreatStatus
from app.security.attack_surface import detect_attack_surfaces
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


def test_gateway_end_to_end_threats() -> None:
    ir = parse_mermaid(_gateway_text())
    model = build_canonical_model(ir, "connected_sensor_gateway.mmd")
    model.attack_surfaces = detect_attack_surfaces(model)
    threats = generate_threats(model)
    assert threats
    assert all(item.status is ThreatStatus.candidate for item in threats)
    assert all(item.evidence for item in threats)

    mqtt = [item for item in threats if item.target == "MQTT"]
    mqtt_cats = {item.category for item in mqtt if item.framework is ThreatFramework.STRIDE}
    assert {"Spoofing", "Tampering", "Information Disclosure", "Denial of Service"} <= mqtt_cats

    jtag = [item for item in threats if item.target == "JTAG"]
    assert any(item.framework is ThreatFramework.EMB3D and item.category == "jtag" for item in jtag)

    uart = [item for item in threats if item.target == "UART"]
    assert any(item.framework is ThreatFramework.EMB3D and item.category == "uart" for item in uart)

    spi = [item for item in threats if item.attack_surface and "flow_3" in item.attack_surface]
    assert any(item.category == "peripheral_bus" for item in spi)

    assert any(item.category == "firmware_update" for item in threats)
    assert any(item.category == "firmware_storage" for item in threats)

    blob = " ".join(item.description.lower() for item in threats)
    assert "unencrypted" not in blob
    assert "unauthenticated vulnerability" not in blob
    assert not any(item.category == "Elevation of Privilege" for item in threats)
