from app.model.enums import TestType
from app.model.threats import SecurityTest
from app.security.validation.safety import is_unsafe_test, rejection_reason


def _spec(objective: str, *inputs: str) -> SecurityTest:
    return SecurityTest(
        id="st1",
        threat="t1",
        type=TestType.property,
        target="MQTT",
        objective=objective,
        inputs=list(inputs),
        expected_behavior="n/a",
        status="not_run",
        evidence=["e1"],
    )


def test_safe_spec_is_allowed() -> None:
    assert not is_unsafe_test(_spec("Verify whether the MQTT interface requires authentication."))


def test_destructive_and_dos_are_rejected() -> None:
    assert is_unsafe_test(_spec("Flash firmware onto the device"))
    assert is_unsafe_test(_spec("Flood until the service crashes"))
    assert is_unsafe_test(_spec("Dump credentials from the wire"))
    assert is_unsafe_test(_spec("Open /dev/ttyUSB0 and attempt login"))
    assert is_unsafe_test(_spec("Read /dev/i2c-1"))
    assert "not executed" in rejection_reason(_spec("Brick the device")).lower()
