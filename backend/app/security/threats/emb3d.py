from __future__ import annotations

from app.model.canonical import CanonicalModel
from app.model.entities import AttackSurface, Component
from app.model.enums import InterfaceType, PrivilegeLevel, SecurityStatus
from app.security.threats.mappings import load_emb3d_knowledge
from app.security.threats.stride import ThreatDraft

_ELEVATED = {PrivilegeLevel.system, PrivilegeLevel.kernel, PrivilegeLevel.hardware}
_FORBIDDEN = ("unencrypted", "unauthenticated vulnerability", "is unauthenticated")


def emb3d_drafts(model: CanonicalModel, surface: AttackSurface, component: Component | None) -> list[ThreatDraft]:
    knowledge = load_emb3d_knowledge()["categories"]
    categories = _eligible(surface, component)
    drafts: list[ThreatDraft] = []
    for category in categories:
        spec = knowledge[category]
        drafts.append(
            ThreatDraft(
                category=category,
                title=spec["title"],
                description=_description(category, surface),
                mitigations=list(spec["mitigations"]),
                assumptions=_assumptions(surface, category, component),
            )
        )
    for draft in drafts:
        lowered = draft.description.lower()
        assert not any(phrase in lowered for phrase in _FORBIDDEN)
    return drafts


def _eligible(surface: AttackSurface, component: Component | None) -> list[str]:
    protocol = (surface.protocol or "").upper()
    name = surface.name.lower()
    found: list[str] = []
    if protocol == "JTAG" or "jtag" in name:
        found.extend(["jtag", "debug_interface", "physical_access"])
    elif protocol == "UART" or "uart" in name:
        found.extend(["uart", "debug_interface", "physical_access"])
    elif protocol == "USB" or surface.category is InterfaceType.physical:
        found.extend(["debug_interface", "physical_access"])
    if surface.category is InterfaceType.firmware or (
        "firmware" in name and "update" in name
    ):
        found.append("firmware_update")
    if surface.category is InterfaceType.storage or "flash" in name or "eeprom" in name:
        found.extend(["firmware_storage", "sensitive_data"])
    if surface.category is InterfaceType.peripheral or protocol in {"SPI", "I2C", "CAN", "GPIO"} or (
        surface.protocol and "/" in surface.protocol
    ):
        if protocol in {"SPI", "I2C", "CAN", "GPIO"} or (surface.protocol or "").upper().find("SPI") >= 0:
            found.append("peripheral_bus")
    if surface.category is InterfaceType.memory:
        found.append("memory_access")
    if component is not None and component.privilege_level in _ELEVATED:
        found.append("privileged_interaction")
    unique: list[str] = []
    for item in found:
        if item not in unique:
            unique.append(item)
    return unique


def _description(category: str, surface: AttackSurface) -> str:
    label = surface.protocol or surface.name
    if category == "jtag":
        return (
            f"JTAG on {label} may allow low-level debug interaction, including firmware or memory manipulation "
            "if the interface is reachable and enabled; the architecture does not establish that it is enabled."
        )
    if category == "uart":
        return (
            f"A UART console on {label} may allow debug interaction or observation of output "
            "if the interface is reachable and enabled; the architecture does not establish that it is enabled."
        )
    if category == "debug_interface":
        return f"Debug access associated with {label} may allow unauthorized low-level interaction."
    if category == "physical_access":
        return f"Physical access to {label} may be required or sufficient for this candidate; it is assumed, not proven."
    if category == "firmware_update":
        return (
            f"An attacker may tamper with firmware or attempt unauthorized installation via {label} "
            "if update authenticity is not established by the architecture."
        )
    if category == "firmware_storage":
        return f"Firmware or data in {label} may be modified or disclosed if storage protections are absent or misconfigured."
    if category == "sensitive_data":
        return f"Sensitive images or data associated with {label} may be disclosed if confidentiality at rest is not established."
    if category == "peripheral_bus":
        return f"An attacker may inject or manipulate peripheral traffic on {label}, or observe it if confidentiality is not established."
    if category == "memory_access":
        return f"Explicit memory-access evidence associated with {label} may allow data or control-plane manipulation."
    if category == "privileged_interaction":
        return f"Interaction with {label} may reach a component the model records as privileged."
    return f"Embedded candidate threat ({category}) associated with {label}."


def _assumptions(surface: AttackSurface, category: str, component: Component | None) -> list[str]:
    assumptions: list[str] = []
    if surface.authentication is SecurityStatus.unknown:
        assumptions.append("Authentication configuration is not specified by the architecture.")
    if surface.encryption is SecurityStatus.unknown:
        assumptions.append("Encryption state is unknown.")
    if category in {"jtag", "uart", "debug_interface", "physical_access"}:
        assumptions.append("Physical access is assumed possible for this candidate.")
        assumptions.append("The architecture does not establish whether the debug interface is enabled.")
    if component is not None and component.privilege_level == PrivilegeLevel.unknown:
        assumptions.append("Component privilege level is unknown; elevation is not asserted as a fact.")
    return assumptions
