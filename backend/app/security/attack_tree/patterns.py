from __future__ import annotations

from dataclasses import dataclass

from app.model.enums import AttackNodeType, LogicType, ThreatFramework
from app.model.threats import Threat


@dataclass(frozen=True)
class ChildSpec:
    node_type: AttackNodeType
    text: str
    inferred: bool = False


@dataclass(frozen=True)
class TreePattern:
    goal: str
    logic: LogicType
    children: tuple[ChildSpec, ...]


def pattern_for_threat(threat: Threat, label: str) -> TreePattern:
    if threat.framework is ThreatFramework.EMB3D:
        return _emb3d_pattern(threat.category, label)
    return _stride_pattern(threat.category, label)


def _stride_pattern(category: str, label: str) -> TreePattern:
    if category == "Spoofing":
        return TreePattern(
            goal=f"Impersonate a legitimate {label} peer",
            logic=LogicType.OR,
            children=(
                ChildSpec(AttackNodeType.action, f"Obtain {label} client credentials", inferred=True),
                ChildSpec(AttackNodeType.action, f"Compromise a legitimate {label} identity", inferred=True),
            ),
        )
    if category == "Tampering":
        return TreePattern(
            goal=f"Tamper with {label} communication or payload",
            logic=LogicType.AND,
            children=(
                ChildSpec(AttackNodeType.action, f"Reach the {label} interface or path"),
                ChildSpec(AttackNodeType.action, f"Modify {label} messages or payload", inferred=True),
                ChildSpec(AttackNodeType.action, "Deliver the modified payload"),
            ),
        )
    if category == "Information Disclosure":
        return TreePattern(
            goal=f"Obtain sensitive data associated with {label}",
            logic=LogicType.OR,
            children=(
                ChildSpec(AttackNodeType.action, f"Access the exposed {label} interface"),
                ChildSpec(AttackNodeType.action, f"Observe {label} communication", inferred=True),
                ChildSpec(AttackNodeType.action, "Read accessible storage if reachable", inferred=True),
            ),
        )
    if category == "Denial of Service":
        return TreePattern(
            goal=f"Disrupt {label} service availability",
            logic=LogicType.OR,
            children=(
                ChildSpec(AttackNodeType.action, f"Flood {label} with requests or messages", inferred=True),
                ChildSpec(AttackNodeType.action, "Exhaust connection or resource capacity", inferred=True),
            ),
        )
    if category == "Elevation of Privilege":
        return TreePattern(
            goal="Reach privileged functionality",
            logic=LogicType.AND,
            children=(
                ChildSpec(AttackNodeType.action, "Reach the privileged interface"),
                ChildSpec(AttackNodeType.condition, "A privilege boundary is recorded in the model"),
                ChildSpec(AttackNodeType.action, "Use the recorded privilege boundary", inferred=True),
            ),
        )
    if category == "Repudiation":
        return TreePattern(
            goal=f"Perform {label} actions without accountability",
            logic=LogicType.AND,
            children=(
                ChildSpec(AttackNodeType.action, f"Perform a security-relevant {label} action"),
                ChildSpec(AttackNodeType.condition, "The model records missing logging or accountability"),
            ),
        )
    return TreePattern(
        goal=f"Achieve {category} against {label}",
        logic=LogicType.OR,
        children=(
            ChildSpec(AttackNodeType.action, f"Interact with {label}"),
            ChildSpec(AttackNodeType.action, f"Abuse {label} using an unstated weakness", inferred=True),
        ),
    )


def _emb3d_pattern(category: str, label: str) -> TreePattern:
    if category in {"jtag", "debug_interface"}:
        return TreePattern(
            goal="Obtain unauthorized low-level device access",
            logic=LogicType.AND,
            children=(
                ChildSpec(AttackNodeType.condition, "Gain physical or debug access", inferred=True),
                ChildSpec(AttackNodeType.action, f"Access the {label} debug interface"),
                ChildSpec(AttackNodeType.action, "Use debug functionality at the recorded interface", inferred=True),
            ),
        )
    if category == "uart":
        return TreePattern(
            goal="Abuse UART console",
            logic=LogicType.AND,
            children=(
                ChildSpec(AttackNodeType.condition, "Gain physical access", inferred=True),
                ChildSpec(AttackNodeType.action, "Connect to UART"),
                ChildSpec(AttackNodeType.action, "Access console functionality", inferred=True),
            ),
        )
    if category == "physical_access":
        return TreePattern(
            goal=f"Use physical access against {label}",
            logic=LogicType.AND,
            children=(
                ChildSpec(AttackNodeType.condition, "Gain physical access", inferred=True),
                ChildSpec(AttackNodeType.action, f"Reach the {label} connector or interface"),
            ),
        )
    if category == "firmware_update":
        return TreePattern(
            goal="Install unauthorized firmware",
            logic=LogicType.AND,
            children=(
                ChildSpec(AttackNodeType.action, "Reach the firmware update mechanism"),
                ChildSpec(AttackNodeType.condition, "Update authenticity is not established by the architecture", inferred=True),
                ChildSpec(AttackNodeType.action, "Supply modified firmware", inferred=True),
                ChildSpec(AttackNodeType.action, "Cause the update to execute"),
            ),
        )
    if category == "firmware_storage":
        return TreePattern(
            goal="Modify or extract firmware",
            logic=LogicType.OR,
            children=(
                ChildSpec(AttackNodeType.action, "Reach firmware storage"),
                ChildSpec(AttackNodeType.action, "Read stored firmware", inferred=True),
                ChildSpec(AttackNodeType.action, "Modify stored firmware", inferred=True),
            ),
        )
    if category == "peripheral_bus":
        return TreePattern(
            goal="Manipulate peripheral communication",
            logic=LogicType.OR,
            children=(
                ChildSpec(AttackNodeType.condition, "Access the physical bus", inferred=True),
                ChildSpec(AttackNodeType.action, "Observe or inject bus traffic", inferred=True),
                ChildSpec(AttackNodeType.action, "Manipulate peripheral interaction", inferred=True),
            ),
        )
    if category == "memory_access":
        return TreePattern(
            goal="Abuse recorded memory access",
            logic=LogicType.AND,
            children=(
                ChildSpec(AttackNodeType.action, "Reach the recorded memory-access surface"),
                ChildSpec(AttackNodeType.action, "Read or modify memory through that surface", inferred=True),
            ),
        )
    if category == "sensitive_data":
        return TreePattern(
            goal="Obtain sensitive firmware or data",
            logic=LogicType.OR,
            children=(
                ChildSpec(AttackNodeType.action, "Access an exposed interface"),
                ChildSpec(AttackNodeType.action, "Read accessible storage"),
            ),
        )
    if category == "privileged_interaction":
        return TreePattern(
            goal="Reach privileged hardware or software interaction",
            logic=LogicType.AND,
            children=(
                ChildSpec(AttackNodeType.action, "Reach the privileged interface"),
                ChildSpec(AttackNodeType.condition, "The model records elevated privilege"),
            ),
        )
    return TreePattern(
        goal=f"Abuse {label}",
        logic=LogicType.OR,
        children=(
            ChildSpec(AttackNodeType.action, f"Reach {label}"),
            ChildSpec(AttackNodeType.action, f"Interact with {label}", inferred=True),
        ),
    )
