from app.model.enums import (
    Criticality,
    ExposureLevel,
    PrivilegeLevel,
    SecurityStatus,
    TestStatus,
    TestType,
    ThreatFramework,
    ThreatStatus,
)
from app.model.threats import Threat
from app.security.testing import generate_security_tests
from app.security.threats import generate_threats
from tests.security.testing.conftest import base_model, mqtt_component, mqtt_surface


def _mqtt_model(**surface_kw):
    return base_model(
        components=[mqtt_component()],
        attack_surfaces=[
            mqtt_surface(
                authentication=surface_kw.get("authentication", SecurityStatus.unknown),
                encryption=surface_kw.get("encryption", SecurityStatus.unknown),
                exposure=surface_kw.get("exposure", ExposureLevel.external),
            )
        ],
    )


def test_security_test_creation_and_linkage() -> None:
    tests = generate_security_tests(_mqtt_model())
    assert tests
    item = tests[0]
    assert item.id.startswith("stest_")
    assert item.threat
    assert item.attack_path
    assert item.attack_path.startswith("node_")
    assert item.type in TestType
    assert item.target == "MQTT"
    assert item.objective
    assert "spoofing" not in item.objective.lower() or "reject" in item.objective.lower()
    assert item.inputs
    assert item.expected_behavior
    assert item.status is TestStatus.not_run
    assert item.evidence == ["e1"]


def test_all_tests_not_run_with_evidence() -> None:
    tests = generate_security_tests(_mqtt_model())
    assert all(item.status is TestStatus.not_run for item in tests)
    assert all(item.evidence for item in tests)
    assert not any(item.status in {TestStatus.passed, TestStatus.failed, TestStatus.running} for item in tests)


def test_unknown_authentication_handling() -> None:
    tests = generate_security_tests(_mqtt_model(authentication=SecurityStatus.unknown))
    blob = " ".join(item.objective.lower() for item in tests)
    assert "requires authentication" in blob
    assert "bypassable" not in blob


def test_unknown_encryption_handling() -> None:
    tests = generate_security_tests(_mqtt_model(encryption=SecurityStatus.unknown))
    blob = " ".join(item.objective.lower() for item in tests)
    assert "whether confidentiality protection is applied" in blob
    assert "capture unencrypted" not in blob


def test_unknown_privilege_handling() -> None:
    model = base_model(
        components=[mqtt_component(PrivilegeLevel.unknown)],
        attack_surfaces=[
            mqtt_surface(
                authentication=SecurityStatus.unknown,
                encryption=SecurityStatus.unknown,
                exposure=ExposureLevel.external,
            )
        ],
        threats=[
            Threat(
                id="thr_injected_eop",
                framework=ThreatFramework.STRIDE,
                category="Elevation of Privilege",
                title="EoP",
                description="injected",
                target="MQTT",
                attack_surface="as_AS-001_if1",
                severity=Criticality.unknown,
                confidence=0.6,
                status=ThreatStatus.candidate,
                evidence=["e1"],
            )
        ],
    )
    tests = generate_security_tests(model)
    assert not any("lower-privileged" in item.objective.lower() for item in tests)


def test_unknown_exposure_handling() -> None:
    tests = generate_security_tests(_mqtt_model(exposure=ExposureLevel.unknown))
    blob = " ".join(f"{item.objective} {item.expected_behavior}" for item in tests).lower()
    assert "internet" not in blob
    assert "remotely" not in blob


def test_deterministic_ids_and_dedup() -> None:
    model = _mqtt_model()
    first = generate_security_tests(model)
    second = generate_security_tests(model)
    assert [item.id for item in first] == [item.id for item in second]
    keys = [(item.threat, item.type, item.target, item.objective) for item in first]
    assert len(keys) == len(set(keys))


def test_duplicate_threat_does_not_duplicate_tests() -> None:
    model = _mqtt_model()
    threats = generate_threats(model)
    model2 = model.model_copy(update={"threats": threats + [threats[0]]})
    tests = generate_security_tests(model2)
    keys = [(item.threat, item.type.value, item.target, item.objective) for item in tests]
    assert len(keys) == len(set(keys))
