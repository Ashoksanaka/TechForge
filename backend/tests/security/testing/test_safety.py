import pytest

from app.security.testing.safety import assert_safe, is_safe_specification


def test_safe_objectives_pass() -> None:
    assert is_safe_specification("Determine whether invalid credentials are rejected.")
    assert_safe("Verify resource-limit configuration", "bounded malformed messages")


def test_forbidden_phrases_fail() -> None:
    assert not is_safe_specification("Flood until the service crashes")
    assert not is_safe_specification("Brick the device")
    assert not is_safe_specification("Capture unencrypted credentials from the wire")
    with pytest.raises(ValueError):
        assert_safe("Disable watchdog and disable security")
