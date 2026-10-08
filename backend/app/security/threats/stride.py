from __future__ import annotations

from dataclasses import dataclass

from app.model.canonical import CanonicalModel
from app.model.entities import AttackSurface, Component
from app.model.enums import InterfaceType, PrivilegeLevel, SecurityStatus
from app.security.threats.mappings import load_stride_knowledge

_ELEVATED = {PrivilegeLevel.system, PrivilegeLevel.kernel, PrivilegeLevel.hardware}
_NETWORKISH = {InterfaceType.network, InterfaceType.wireless, InterfaceType.application}
_DEBUG = {InterfaceType.physical}
_FORBIDDEN_PHRASES = ("unencrypted", "unauthenticated vulnerability", "is unauthenticated")


@dataclass(frozen=True)
class ThreatDraft:
    category: str
    title: str
    description: str
    mitigations: list[str]
    assumptions: list[str]


def stride_drafts(model: CanonicalModel, surface: AttackSurface, component: Component | None) -> list[ThreatDraft]:
    knowledge = load_stride_knowledge()["categories"]
    letters = _eligible_stride(model, surface, component)
    drafts: list[ThreatDraft] = []
    for category in letters:
        spec = knowledge[category]
        drafts.append(
            ThreatDraft(
                category=category,
                title=_title(category, surface),
                description=_description(category, surface),
                mitigations=list(spec["mitigations"]),
                assumptions=_assumptions(surface, category, component),
            )
        )
    for draft in drafts:
        lowered = draft.description.lower()
        assert not any(phrase in lowered for phrase in _FORBIDDEN_PHRASES)
    return drafts


def _eligible_stride(
    model: CanonicalModel, surface: AttackSurface, component: Component | None
) -> list[str]:
    protocol = (surface.protocol or "").upper()
    name = f"{surface.name} {protocol}"
    categories: list[str] = []

    if surface.category is InterfaceType.storage:
        categories.extend(["Tampering", "Information Disclosure"])
    elif surface.category in _NETWORKISH or protocol in {"MQTT", "HTTP", "HTTPS", "TCP", "UDP", "DNS", "DHCP"}:
        categories.extend(["Spoofing", "Tampering", "Information Disclosure", "Denial of Service"])
    elif surface.category is InterfaceType.firmware or (
        "firmware" in name.lower() and "update" in name.lower()
    ):
        categories.extend(["Spoofing", "Tampering"])
    elif surface.category is InterfaceType.peripheral:
        categories.extend(["Tampering", "Information Disclosure"])
    elif surface.category is InterfaceType.memory:
        categories.extend(["Tampering", "Information Disclosure"])
    elif surface.category in _DEBUG or protocol in {"JTAG", "UART", "USB"}:
        categories.extend(["Tampering", "Information Disclosure"])
    elif "jtag" in name.lower() or "uart" in name.lower():
        categories.extend(["Tampering", "Information Disclosure"])

    if _has_elevated_privilege(component) and categories:
        if "Elevation of Privilege" not in categories:
            categories.append("Elevation of Privilege")

    if _lacks_accountability(model, surface) and "Repudiation" not in categories:
        categories.append("Repudiation")

    unique: list[str] = []
    for item in categories:
        if item not in unique:
            unique.append(item)
    return unique


def _has_elevated_privilege(component: Component | None) -> bool:
    return component is not None and component.privilege_level in _ELEVATED


def _lacks_accountability(model: CanonicalModel, surface: AttackSurface) -> bool:
    for prop in model.security_properties:
        if prop.target not in {surface.component, surface.interface, surface.id}:
            continue
        blob = f"{prop.name} {prop.value}".lower()
        if "log" in blob or "audit" in blob or "accountability" in blob:
            return prop.value.lower() in {"disabled", "absent", "none"}
    return False


def _title(category: str, surface: AttackSurface) -> str:
    label = surface.protocol or surface.name
    return f"{category} candidate on {label}"


def _description(category: str, surface: AttackSurface) -> str:
    label = surface.protocol or surface.name
    if category == "Spoofing":
        return (
            f"An attacker may impersonate a legitimate peer, client, or server on {label}. "
            "Authentication posture requires validation; the architecture does not establish it as a confirmed weakness."
        )
    if category == "Tampering":
        return (
            f"An attacker may modify messages, commands, or stored data associated with {label} "
            "if integrity protections are absent or incorrectly configured."
        )
    if category == "Information Disclosure":
        return (
            f"An attacker may be able to disclose {label} traffic or stored data if confidentiality "
            "protections are absent or incorrectly configured; the current architecture does not establish the encryption state."
        )
    if category == "Denial of Service":
        return f"An attacker may flood or disrupt {label}, reducing availability of the exposed service or path."
    if category == "Elevation of Privilege":
        return (
            f"An attacker may abuse {label} to reach a more privileged component. "
            "This candidate is emitted only because the model records an elevated privilege level."
        )
    if category == "Repudiation":
        return (
            f"Security-relevant actions on {label} may lack adequate accountability or logging evidence "
            "based on explicit model properties."
        )
    return f"Candidate {category} threat associated with {label}."


def _assumptions(surface: AttackSurface, category: str, component: Component | None) -> list[str]:
    assumptions: list[str] = []
    if surface.authentication is SecurityStatus.unknown:
        assumptions.append("Authentication configuration is not specified by the architecture.")
    if surface.encryption is SecurityStatus.unknown and category in {"Information Disclosure", "Tampering"}:
        assumptions.append("Encryption state is unknown.")
    if surface.category in _DEBUG or (surface.protocol or "").upper() in {"JTAG", "UART", "USB"}:
        assumptions.append("Physical access is assumed possible for this candidate.")
        assumptions.append("The architecture does not establish whether the debug interface is enabled.")
    return assumptions
