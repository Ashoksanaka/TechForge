from __future__ import annotations

import json
import re
from functools import lru_cache
from typing import Any

from app.knowledge.fs import project_knowledge_dir as _knowledge_dir

from app.model.enums import (
    ComponentType,
    ExposureLevel,
    InterfaceType,
    PrivilegeLevel,
    SecurityStatus,
    TrustLevel,
)

_FIRMWARE_PHRASES = (
    "firmware update",
    "over-the-air",
    "bootloader",
    "recovery",
    "ota",
)

_DATASTORE_TYPES = (
    ("sd card", "sd card"),
    ("eeprom", "eeprom"),
    ("database", "database"),
    ("storage", "storage"),
    ("memory", "memory"),
    ("flash", "flash"),
    ("sram", "sram"),
    ("dram", "dram"),
)

_EXTERNAL_PHRASES = (
    "mobile app",
    "external sensor",
    "external device",
    "administrator",
    "internet",
    "cloud",
    "admin",
    "user",
)

_PRIVILEGE_RULES = (
    ("kernel", PrivilegeLevel.kernel),
    ("privileged", PrivilegeLevel.system),
    ("application", PrivilegeLevel.application),
    ("hardware", PrivilegeLevel.hardware),
    ("system", PrivilegeLevel.system),
    ("root", PrivilegeLevel.system),
    ("user", PrivilegeLevel.user),
)

_EXPLICIT_PROPERTIES = (
    ("signature verification", "signature_verification", "enabled"),
    ("secure boot", "secure_boot", "enabled"),
    ("tls enabled", "encryption", "enabled"),
    ("jtag disabled", "jtag", "disabled"),
    ("authenticated mqtt", "authentication", "enabled"),
    ("encrypted mqtt", "encryption", "enabled"),
    ("authenticated", "authentication", "enabled"),
    ("encrypted", "encryption", "enabled"),
    ("https", "encryption", "enabled"),
    ("tls", "encryption", "enabled"),
)


class ProtocolInfo:
    def __init__(self, name: str, interface_type: InterfaceType, encrypted: SecurityStatus | None) -> None:
        self.name = name
        self.interface_type = interface_type
        self.encrypted = encrypted


def _has_phrase(text: str, phrase: str) -> bool:
    return re.search(rf"(?<![A-Za-z0-9]){re.escape(phrase)}(?![A-Za-z0-9])", text, flags=re.IGNORECASE) is not None


@lru_cache(maxsize=1)
def load_protocol_registry() -> dict[str, dict[str, Any]]:
    path = _knowledge_dir() / "protocols" / "protocols.json"
    return json.loads(path.read_text())


def _protocol_match_table() -> list[tuple[str, ProtocolInfo]]:
    table: list[tuple[str, ProtocolInfo]] = []
    for name, spec in load_protocol_registry().items():
        interface_type = InterfaceType(spec["interface_type"])
        encrypted_raw = spec.get("encrypted")
        encrypted = SecurityStatus(encrypted_raw) if encrypted_raw else None
        info = ProtocolInfo(name, interface_type, encrypted)
        keys = [name, *spec.get("aliases", [])]
        for key in keys:
            table.append((key, info))
    table.sort(key=lambda item: len(item[0]), reverse=True)
    return table


def match_protocols(text: str) -> list[ProtocolInfo]:
    found: list[ProtocolInfo] = []
    seen: set[str] = set()
    for key, info in _protocol_match_table():
        if info.name in seen:
            continue
        if _has_phrase(text, key):
            found.append(info)
            seen.add(info.name)
    return found


def is_external_entity(label: str) -> bool:
    return any(_has_phrase(label, phrase) for phrase in _EXTERNAL_PHRASES)


def datastore_type(label: str, shape: str | None) -> str | None:
    for phrase, type_name in _DATASTORE_TYPES:
        if _has_phrase(label, phrase):
            return type_name
    if shape == "cylinder":
        return "storage"
    return None


def is_firmware_capability(label: str) -> bool:
    return any(_has_phrase(label, phrase) for phrase in _FIRMWARE_PHRASES)


def classify_privilege(label: str) -> PrivilegeLevel:
    for phrase, level in _PRIVILEGE_RULES:
        if _has_phrase(label, phrase):
            return level
    return PrivilegeLevel.unknown


def classify_trust(label: str, *, external: bool) -> TrustLevel:
    if external:
        return TrustLevel.untrusted
    if _has_phrase(label, "untrusted"):
        return TrustLevel.untrusted
    if _has_phrase(label, "trusted"):
        return TrustLevel.trusted
    return TrustLevel.unknown


def classify_exposure(label: str) -> ExposureLevel:
    lowered = label.lower()
    if "internet-facing" in lowered or "internet facing" in lowered or "internet exposed" in lowered or "internet-exposed" in lowered:
        return ExposureLevel.external
    if _has_phrase(label, "local"):
        return ExposureLevel.local
    if _has_phrase(label, "physical"):
        return ExposureLevel.physical
    return ExposureLevel.unknown


def classify_component_type(label: str, protocols: list[ProtocolInfo]) -> ComponentType:
    if _has_phrase(label, "service"):
        return ComponentType.service
    if any(_has_phrase(label, token) for token in ("mcu", "microcontroller", "cpu", "soc", "chip")):
        return ComponentType.hardware
    if _has_phrase(label, "hardware"):
        return ComponentType.hardware
    if _has_phrase(label, "process"):
        return ComponentType.process
    if any(item.interface_type == InterfaceType.physical for item in protocols):
        return ComponentType.hardware
    return ComponentType.software


def classify_technology(label: str, protocols: list[ProtocolInfo]) -> str | None:
    if protocols:
        return protocols[0].name
    if is_firmware_capability(label):
        return "firmware"
    return None


def explicit_security_properties(text: str) -> list[tuple[str, str]]:
    properties: list[tuple[str, str]] = []
    seen: set[str] = set()
    for phrase, name, value in _EXPLICIT_PROPERTIES:
        if name in seen:
            continue
        if _has_phrase(text, phrase):
            properties.append((name, value))
            seen.add(name)
    return properties


def edge_protocol_and_data(label: str | None) -> tuple[str | None, str | None]:
    if not label:
        return None, None
    protocols = match_protocols(label)
    if not protocols:
        return None, label
    parts = [part.strip() for part in re.split(r"[/,]", label) if part.strip()]
    if parts and all(match_protocols(part) for part in parts):
        return label, None
    if len(protocols) == 1 and _has_phrase(label, protocols[0].name):
        leftover = re.sub(rf"(?i){re.escape(protocols[0].name)}", "", label).strip(" -_/")
        if leftover:
            return protocols[0].name, label
        return protocols[0].name, None
    return protocols[0].name, None
