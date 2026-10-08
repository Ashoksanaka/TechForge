from __future__ import annotations

import re

_FORBIDDEN = (
    "destroy data",
    "brick",
    "permanently modify firmware",
    "disable security",
    "disable watchdog",
    "uncontrolled flood",
    "flood until",
    "damage hardware",
    "capture unencrypted",
    "dump credentials",
    "bypassable",
    "exploit the device",
)


def is_safe_specification(text: str) -> bool:
    blob = text.lower()
    return not any(phrase in blob for phrase in _FORBIDDEN)


def assert_safe(*parts: str) -> None:
    combined = " ".join(parts)
    if not is_safe_specification(combined):
        raise ValueError(f"Unsafe test specification rejected: {combined}")
