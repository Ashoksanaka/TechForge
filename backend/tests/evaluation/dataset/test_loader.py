from app.evaluation.dataset import UnknownScenarioError, build_baseline, list_scenarios, load_scenario
from app.extraction.mermaid import parse_mermaid
from app.evaluation.dataset.loader import load_architecture_text
from app.model.enums import PrivilegeLevel, SecurityStatus


def test_all_scenarios_load_and_parse() -> None:
    scenarios = list_scenarios()
    assert len(scenarios) >= 8
    ids = {item.id for item in scenarios}
    assert {
        "connected_sensor_gateway",
        "http_service",
        "https_service",
        "firmware_update",
        "debug_interfaces",
        "peripheral_gateway",
        "privileged_service",
        "unknown_security_properties",
    } <= ids
    for spec in scenarios:
        loaded = load_scenario(spec.id)
        assert loaded.expected_concepts
        text = load_architecture_text(loaded)
        ir = parse_mermaid(text)
        assert ir.nodes
        model = build_baseline(loaded)
        assert model.attack_surfaces or spec.id == "unknown_security_properties"


def test_invalid_scenario() -> None:
    try:
        load_scenario("does_not_exist")
    except UnknownScenarioError as exc:
        assert "does_not_exist" in str(exc)
    else:
        raise AssertionError("expected UnknownScenarioError")


def test_unknown_and_https_properties() -> None:
    unknown = build_baseline("unknown_security_properties")
    assert all(item.authenticated is SecurityStatus.unknown for item in unknown.interfaces)
    assert all(item.privilege_level is PrivilegeLevel.unknown for item in unknown.components)
    https = build_baseline("https_service")
    assert any(item.encrypted is SecurityStatus.enabled for item in https.interfaces)


def test_privileged_target_is_recorded() -> None:
    model = build_baseline("privileged_service")
    assert any(item.privilege_level is PrivilegeLevel.system for item in model.components)


def test_deterministic_repeatability() -> None:
    first = build_baseline("connected_sensor_gateway")
    second = build_baseline("connected_sensor_gateway")
    assert [item.id for item in first.attack_surfaces] == [item.id for item in second.attack_surfaces]
    assert [item.id for item in first.threats] == [item.id for item in second.threats]
    assert [item.id for item in first.attack_trees] == [item.id for item in second.attack_trees]
    assert [item.id for item in first.security_tests] == [item.id for item in second.security_tests]
