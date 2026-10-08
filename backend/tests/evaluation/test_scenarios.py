from app.evaluation.scenarios import SCENARIOS, build_scenario_model
from app.model.enums import SecurityStatus


def test_scenario_catalog() -> None:
    names = {item.name for item in SCENARIOS}
    assert names >= {
        "connected_sensor_gateway",
        "http_https",
        "firmware_update",
        "debug_ports",
        "peripheral_bus",
        "unknown_properties",
        "explicit_https",
    }


def test_unknown_and_explicit_property_scenarios() -> None:
    unknown = next(item for item in SCENARIOS if item.name == "unknown_properties")
    explicit = next(item for item in SCENARIOS if item.name == "explicit_https")
    unknown_model = build_scenario_model(unknown)
    explicit_model = build_scenario_model(explicit)
    mqtt = next(item for item in unknown_model.interfaces if item.protocol == "MQTT")
    assert mqtt.authenticated is SecurityStatus.unknown
    https = next(item for item in explicit_model.interfaces if item.protocol == "HTTPS")
    assert https.encrypted is SecurityStatus.enabled
    assert unknown_model.threats
    assert explicit_model.threats
