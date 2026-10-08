from app.model.enums import AttackNodeType, LogicType, ThreatFramework, ThreatStatus, Criticality
from app.model.threats import Threat
from app.security.attack_tree.patterns import pattern_for_threat


def _threat(category: str, framework: ThreatFramework = ThreatFramework.STRIDE) -> Threat:
    return Threat(
        id="t1",
        framework=framework,
        category=category,
        title=category,
        description="x",
        target="c1",
        attack_surface="as1",
        severity=Criticality.unknown,
        confidence=0.6,
        status=ThreatStatus.candidate,
        evidence=["e1"],
    )


def test_stride_spoofing_tree_is_or() -> None:
    pattern = pattern_for_threat(_threat("Spoofing"), "MQTT")
    assert pattern.logic is LogicType.OR
    assert "Impersonate" in pattern.goal
    assert len(pattern.children) >= 2


def test_stride_tampering_tree_is_and() -> None:
    pattern = pattern_for_threat(_threat("Tampering"), "MQTT")
    assert pattern.logic is LogicType.AND
    assert "Tamper" in pattern.goal
    assert len(pattern.children) == 3


def test_stride_information_disclosure_tree_is_or() -> None:
    pattern = pattern_for_threat(_threat("Information Disclosure"), "MQTT")
    assert pattern.logic is LogicType.OR
    assert any("Observe" in child.text or "Access" in child.text for child in pattern.children)


def test_stride_dos_tree_is_or() -> None:
    pattern = pattern_for_threat(_threat("Denial of Service"), "MQTT")
    assert pattern.logic is LogicType.OR
    assert any("Flood" in child.text for child in pattern.children)


def test_firmware_update_pattern_is_and() -> None:
    pattern = pattern_for_threat(_threat("firmware_update", ThreatFramework.EMB3D), "Firmware Update")
    assert pattern.logic is LogicType.AND
    assert "unauthorized firmware" in pattern.goal.lower()
    assert 2 <= len(pattern.children) <= 5


def test_jtag_debug_pattern() -> None:
    pattern = pattern_for_threat(_threat("jtag", ThreatFramework.EMB3D), "JTAG")
    assert pattern.logic is LogicType.AND
    assert any(child.node_type is AttackNodeType.condition for child in pattern.children)
    assert any("debug" in child.text.lower() or "JTAG" in child.text for child in pattern.children)


def test_uart_pattern() -> None:
    pattern = pattern_for_threat(_threat("uart", ThreatFramework.EMB3D), "UART")
    assert "UART" in pattern.goal or "uart" in pattern.goal.lower()
    assert any("UART" in child.text for child in pattern.children)


def test_peripheral_bus_pattern() -> None:
    pattern = pattern_for_threat(_threat("peripheral_bus", ThreatFramework.EMB3D), "SPI/I2C")
    assert pattern.logic is LogicType.OR
    assert any("bus" in child.text.lower() or "peripheral" in child.text.lower() for child in pattern.children)


def test_and_or_not_used_as_decoration() -> None:
    spoof = pattern_for_threat(_threat("Spoofing"), "MQTT")
    tamper = pattern_for_threat(_threat("Tampering"), "MQTT")
    assert spoof.logic is LogicType.OR
    assert tamper.logic is LogicType.AND
    assert spoof.logic is not tamper.logic
