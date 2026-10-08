from __future__ import annotations

from app.model.threats import SecurityTest

_FORBIDDEN = (
    "destroy data",
    "brick",
    "permanently modify firmware",
    "flash firmware",
    "install firmware",
    "disable security",
    "disable watchdog",
    "uncontrolled flood",
    "flood until",
    "damage hardware",
    "capture unencrypted",
    "dump credentials",
    "bypass authentication",
    "bypassable",
    "exploit the device",
    "arbitrary command",
    "arbitrary code",
    "/dev/tty",
    "/dev/i2c",
    "/dev/spidev",
    "jtag hardware",
    "open a socket",
    "send packets",
)


def is_unsafe_test(test: SecurityTest) -> bool:
    blob = " ".join([test.objective, test.expected_behavior, *test.inputs]).lower()
    return any(phrase in blob for phrase in _FORBIDDEN)


def rejection_reason(test: SecurityTest) -> str:
    blob = " ".join([test.objective, test.expected_behavior, *test.inputs]).lower()
    matched = [phrase for phrase in _FORBIDDEN if phrase in blob]
    detail = ", ".join(matched) if matched else "unsafe execution request"
    return f"Test was not executed: unsafe or out-of-scope request ({detail})."
