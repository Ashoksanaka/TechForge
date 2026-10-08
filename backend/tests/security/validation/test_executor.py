from app.model.canonical import CanonicalModel, System
from app.model.entities import Component, Interface
from app.model.enums import (
    ComponentType,
    ExposureLevel,
    ExtractionMethod,
    InterfaceType,
    PrivilegeLevel,
    SecurityStatus,
    SourceType,
    TestStatus,
    TestType,
    TrustLevel,
)
from app.model.evidence import Evidence, EvidenceLocation
from app.model.threats import SecurityTest
from app.security.validation import execute_security_test, execute_security_tests


def _model(authenticated: SecurityStatus) -> CanonicalModel:
    return CanonicalModel(
        system=System(id="system", name="t", version="1"),
        evidence=[
            Evidence(
                id="e1",
                source_type=SourceType.architecture,
                artifact="t.mmd",
                location=EvidenceLocation(line_start=1, line_end=1),
                extraction_method=ExtractionMethod.parser,
                confidence=0.8,
            )
        ],
        components=[
            Component(
                id="MQTT",
                name="MQTT Service",
                type=ComponentType.service,
                privilege_level=PrivilegeLevel.unknown,
                trust_level=TrustLevel.unknown,
                evidence=["e1"],
                interfaces=["if1"],
            )
        ],
        interfaces=[
            Interface(
                id="if1",
                name="MQTT",
                type=InterfaceType.network,
                protocol="MQTT",
                encrypted=SecurityStatus.unknown,
                authenticated=authenticated,
                exposure=ExposureLevel.external,
                component="MQTT",
                evidence=["e1"],
            )
        ],
    )


def _test(objective: str, test_id: str = "stest_1") -> SecurityTest:
    return SecurityTest(
        id=test_id,
        threat="thr1",
        type=TestType.property,
        target="MQTT",
        objective=objective,
        expected_behavior="observable",
        status=TestStatus.not_run,
        evidence=["e1"],
    )


def test_executor_does_not_mutate_spec_and_uses_deterministic_ids() -> None:
    spec = _test("Verify whether the MQTT interface requires authentication.")
    model = _model(SecurityStatus.enabled)
    result = execute_security_test(model, spec)
    assert spec.status is TestStatus.not_run
    assert result.id == "result_stest_1"
    assert result.test == spec.id
    assert result.status is TestStatus.passed
    assert result.evidence == ["e1"]
    assert result.coverage == 1.0
    assert all("password" not in item.lower() for item in result.artifacts)
    again = execute_security_test(model, spec)
    assert again.id == result.id


def test_unsafe_tests_error_without_execution() -> None:
    spec = _test("Flood until the broker crashes", "stest_bad")
    result = execute_security_test(_model(SecurityStatus.enabled), spec)
    assert result.status is TestStatus.error
    assert spec.status is TestStatus.not_run
    assert result.coverage is None
    assert any("not executed" in item.lower() for item in result.observations)


def test_batch_execution_and_artifact_safety() -> None:
    model = _model(SecurityStatus.unknown)
    tests = [
        _test("Verify whether the MQTT interface requires authentication.", "a"),
        _test("Verify whether confidentiality protection is applied to the MQTT communication channel.", "b"),
    ]
    results = execute_security_tests(model, tests)
    assert [item.id for item in results] == ["result_a", "result_b"]
    assert all(item.status is TestStatus.inconclusive for item in results)
    blob = " ".join(item for result in results for item in result.artifacts).lower()
    assert "secret" not in blob
    assert "payload" not in blob
