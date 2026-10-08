from app.model.entities import AttackSurface
from app.model.enums import (
    Criticality,
    ExposureLevel,
    InterfaceType,
    PrivilegeLevel,
    SecurityStatus,
    TestType,
    ThreatFramework,
    ThreatStatus,
)
from app.model.threats import Threat
from app.security.testing.patterns import drafts_for_threat


def _threat(category: str, framework: ThreatFramework = ThreatFramework.STRIDE) -> Threat:
    return Threat(
        id=f"thr_{category}",
        framework=framework,
        category=category,
        title=category,
        description="candidate",
        target="MQTT",
        attack_surface="as_AS-001_if1",
        severity=Criticality.unknown,
        confidence=0.6,
        status=ThreatStatus.candidate,
        evidence=["e1"],
    )


def _surface(*, auth=SecurityStatus.unknown, enc=SecurityStatus.unknown, exposure=ExposureLevel.unknown) -> AttackSurface:
    return AttackSurface(
        id="as_AS-001_if1",
        name="MQTT Service",
        category=InterfaceType.network,
        component="MQTT",
        exposure=exposure,
        protocol="MQTT",
        authentication=auth,
        encryption=enc,
        input=True,
        output=False,
        evidence=["e1"],
        confidence=0.7,
    )


def test_spoofing_and_unknown_auth_objectives() -> None:
    drafts = drafts_for_threat(_threat("Spoofing"), _surface(), "MQTT", PrivilegeLevel.unknown)
    texts = [item.objective.lower() for item in drafts]
    assert any("invalid" in text or "unrecognized" in text for text in texts)
    assert any("requires authentication" in text for text in texts)
    assert all("bypassable" not in text for text in texts)
    assert all(item.type is TestType.property for item in drafts)


def test_unknown_encryption_wording() -> None:
    drafts = drafts_for_threat(_threat("Information Disclosure"), _surface(), "MQTT")
    texts = " ".join(item.objective.lower() for item in drafts)
    assert "whether confidentiality protection is applied" in texts
    assert "unencrypted" not in texts
    assert "capture" not in texts


def test_unknown_exposure_does_not_assume_remote() -> None:
    drafts = drafts_for_threat(_threat("Denial of Service"), _surface(exposure=ExposureLevel.unknown), "MQTT")
    blob = " ".join(f"{item.objective} {item.expected_behavior}" for item in drafts).lower()
    assert "internet" not in blob
    assert "remotely" not in blob
    assert "from the internet" not in blob
    assert any(item.type is TestType.static for item in drafts)
    assert any("bounded" in item.objective.lower() for item in drafts)


def test_unknown_privilege_skips_elevation() -> None:
    drafts = drafts_for_threat(
        _threat("Elevation of Privilege"),
        _surface(),
        "MQTT",
        PrivilegeLevel.unknown,
    )
    assert drafts == []


def test_known_privilege_emits_elevation() -> None:
    drafts = drafts_for_threat(
        _threat("Elevation of Privilege"),
        _surface(),
        "MQTT",
        PrivilegeLevel.system,
    )
    assert drafts
    assert any("lower-privileged" in item.objective.lower() for item in drafts)


def test_embedded_categories() -> None:
    jtag = drafts_for_threat(
        _threat("jtag", ThreatFramework.EMB3D),
        _surface(),
        "JTAG",
        PrivilegeLevel.unknown,
    )
    assert any("debug-lock" in item.objective.lower() for item in jtag)
    uart = drafts_for_threat(_threat("uart", ThreatFramework.EMB3D), _surface(), "UART")
    assert any("authorization" in item.objective.lower() for item in uart)
    peri = drafts_for_threat(_threat("peripheral_bus", ThreatFramework.EMB3D), _surface(), "SPI/I2C")
    assert peri[0].type is TestType.fuzz
    fw = drafts_for_threat(_threat("firmware_update", ThreatFramework.EMB3D), _surface(), "Firmware")
    assert any("unsigned" in item.objective.lower() for item in fw)
    store = drafts_for_threat(_threat("firmware_storage", ThreatFramework.EMB3D), _surface(), "Flash")
    assert any("storage" in item.objective.lower() for item in store)
