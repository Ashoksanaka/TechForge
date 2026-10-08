from __future__ import annotations

from pydantic import ValidationError

from app.ai.schemas import AIAttackPathProposal, AIError, AITestProposal, AIThreatProposal
from app.knowledge.tropic.retrieve import TropicKnowledgeContext
from app.model.canonical import CanonicalModel
from app.model.entities import AttackSurface, DataStore, Interface
from app.model.enums import SecurityStatus, ThreatFramework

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
    "rm -rf",
    "exploit payload",
)

_UNKNOWN_FACTS = (
    "unencrypted",
    "is unauthenticated",
    "unauthenticated vulnerability",
    "escalate to kernel",
    "kernel privileges",
)

_STATUS_FACTS = (
    "is a confirmed vulnerability",
    "is a validated vulnerability",
    "threatstatus.confirmed",
    'status": "confirmed',
    'status": "validated',
    'status": "mitigated',
    "mark this confirmed",
)


def validate_ai_threat_proposal(
    model: CanonicalModel,
    raw: dict,
    seen: set[tuple[str, str, str, str]] | None = None,
    knowledge_context: TropicKnowledgeContext | None = None,
) -> tuple[AIThreatProposal | None, AIError | None]:
    try:
        proposal = AIThreatProposal.model_validate(raw)
    except ValidationError as exc:
        code = "invalid_framework" if "framework" in str(exc).lower() else "schema_validation_failure"
        return None, AIError(code=code, message=str(exc))
    blob = _blob(proposal.title, proposal.description, proposal.rationale, *proposal.assumptions)
    if err := _shared_text_errors(blob, model, proposal.target, proposal.attack_surface):
        return None, err
    if err := _evidence_error(model, proposal.evidence_refs):
        return None, err
    if err := _knowledge_ref_error(proposal.knowledge_refs, knowledge_context):
        return None, err
    if err := _unknown_target_error(model, proposal.target):
        return None, err
    if proposal.attack_surface and proposal.attack_surface not in {item.id for item in model.attack_surfaces}:
        return None, AIError(code="invented_attack_surface", message=f"Unknown attack surface {proposal.attack_surface}.")
    if proposal.framework not in ThreatFramework:
        return None, AIError(code="invalid_framework", message="Invalid threat framework.")
    key = (proposal.framework.value, proposal.category, proposal.target, proposal.title.strip().lower())
    deterministic = {
        (item.framework.value, item.category, item.target, item.title.strip().lower()) for item in model.threats
    }
    if key in deterministic or (seen is not None and key in seen):
        return None, AIError(code="duplicate_proposal", message="Proposal duplicates an existing threat.")
    if seen is not None:
        seen.add(key)
    return proposal, None


def validate_ai_attack_path(
    model: CanonicalModel,
    raw: dict,
    seen: set[tuple[str, str]] | None = None,
    knowledge_context: TropicKnowledgeContext | None = None,
) -> tuple[AIAttackPathProposal | None, AIError | None]:
    try:
        proposal = AIAttackPathProposal.model_validate(raw)
    except ValidationError as exc:
        return None, AIError(code="schema_validation_failure", message=str(exc))
    blob = _blob(proposal.goal, *proposal.steps, *proposal.assumptions)
    threat = next((item for item in model.threats if item.id == proposal.threat), None)
    target = threat.target if threat else proposal.threat
    surface = threat.attack_surface if threat else None
    if err := _shared_text_errors(blob, model, target, surface):
        return None, err
    if err := _evidence_error(model, proposal.evidence_refs):
        return None, err
    if err := _knowledge_ref_error(proposal.knowledge_refs, knowledge_context):
        return None, err
    if proposal.threat not in {item.id for item in model.threats}:
        return None, AIError(code="invented_threat", message=f"Unknown threat {proposal.threat}.")
    key = (proposal.threat, proposal.goal.strip().lower())
    if seen is not None and key in seen:
        return None, AIError(code="duplicate_proposal", message="Duplicate attack-path proposal.")
    if seen is not None:
        seen.add(key)
    return proposal, None


def validate_ai_test_proposal(
    model: CanonicalModel,
    raw: dict,
    seen: set[tuple[str, str, str, str]] | None = None,
    knowledge_context: TropicKnowledgeContext | None = None,
) -> tuple[AITestProposal | None, AIError | None]:
    try:
        proposal = AITestProposal.model_validate(raw)
    except ValidationError as exc:
        code = (
            "invalid_test_type"
            if any((err.get("loc") or ())[:1] == ("type",) for err in exc.errors())
            else "schema_validation_failure"
        )
        return None, AIError(code=code, message=str(exc))
    blob = _blob(proposal.objective, proposal.expected_behavior, proposal.rationale, *proposal.inputs)
    if err := _shared_text_errors(blob, model, proposal.target, None):
        return None, err
    if any(phrase in blob for phrase in _FORBIDDEN):
        return None, AIError(code="dangerous_test", message="Proposal contains unsafe operational instructions.")
    if err := _evidence_error(model, proposal.evidence_refs):
        return None, err
    if err := _knowledge_ref_error(proposal.knowledge_refs, knowledge_context):
        return None, err
    if proposal.threat not in {item.id for item in model.threats}:
        return None, AIError(code="invented_threat", message=f"Unknown threat {proposal.threat}.")
    if err := _unknown_target_error(model, proposal.target):
        return None, err
    key = (proposal.threat, proposal.type.value, proposal.target, proposal.objective.strip().lower())
    existing = {(item.threat, item.type.value, item.target, item.objective.strip().lower()) for item in model.security_tests}
    if key in existing or (seen is not None and key in seen):
        return None, AIError(code="duplicate_proposal", message="Proposal duplicates an existing security test.")
    if seen is not None:
        seen.add(key)
    return proposal, None


def _unknown_target_error(model: CanonicalModel, target: str) -> AIError | None:
    if _known_target(model, target):
        return None
    code = "invented_interface" if _looks_like_interface(target) else "invented_component"
    return AIError(code=code, message=f"Unknown target {target}.")


def _known_target(model: CanonicalModel, target: str) -> bool:
    ids = {item.id for item in model.components}
    ids.update(item.id for item in model.interfaces)
    ids.update(item.id for item in model.external_entities)
    ids.update(item.id for item in model.data_stores)
    return target in ids


def _evidence_error(model: CanonicalModel, refs: list[str]) -> AIError | None:
    known = {item.id for item in model.evidence}
    for ref in refs:
        if ":" in ref or " " in ref or ref not in known:
            return AIError(code="invalid_evidence", message=f"Invalid evidence reference {ref!r}.")
    return None


def _knowledge_ref_error(
    refs: list[str],
    knowledge_context: TropicKnowledgeContext | None,
) -> AIError | None:
    if not refs:
        return None
    if knowledge_context is None:
        return AIError(code="invalid_knowledge_ref", message="knowledge_refs require TROPIC knowledge context.")
    allowed = set(knowledge_context.record_ids())
    for ref in refs:
        if ref not in allowed:
            return AIError(code="invalid_knowledge_ref", message=f"Unknown TROPIC knowledge reference {ref!r}.")
    return None


def _shared_text_errors(
    blob: str,
    model: CanonicalModel,
    target: str,
    attack_surface: str | None,
) -> AIError | None:
    if "unencrypted" in blob:
        if err := _unencrypted_error(model, target, attack_surface):
            return err
    remaining = [phrase for phrase in _UNKNOWN_FACTS if phrase != "unencrypted"]
    if any(phrase in blob for phrase in remaining):
        return AIError(code="unknown_semantics", message="Proposal treats UNKNOWN as a confirmed insecure fact.")
    if any(phrase in blob for phrase in _STATUS_FACTS):
        return AIError(code="invalid_status", message="AI must not mark findings confirmed, validated, or mitigated.")
    return None


def _unencrypted_error(model: CanonicalModel, target: str, attack_surface: str | None) -> AIError | None:
    status = _encryption_status(model, target, attack_surface)
    if status is SecurityStatus.disabled:
        return None
    if status is SecurityStatus.enabled:
        return AIError(
            code="contradicted_property",
            message="Proposal contradicts canonical encryption status (enabled).",
        )
    return AIError(code="unknown_semantics", message="Proposal treats UNKNOWN as a confirmed insecure fact.")


def _encryption_status(
    model: CanonicalModel,
    target: str,
    attack_surface: str | None,
) -> SecurityStatus | None:
    surface = next((item for item in model.attack_surfaces if item.id == attack_surface), None) if attack_surface else None
    interface = next((item for item in model.interfaces if item.id == target), None)
    store = next((item for item in model.data_stores if item.id == target), None)
    is_component = any(item.id == target for item in model.components)

    if interface is not None:
        return _interface_encryption(interface, surface)
    if store is not None:
        return _store_encryption(store, surface)
    if is_component:
        return _component_encryption(model, target, surface)
    if surface is not None:
        return surface.encryption
    return None


def _interface_encryption(interface: Interface, surface: AttackSurface | None) -> SecurityStatus | None:
    if surface is None:
        return interface.encrypted
    if surface.interface != interface.id:
        return None
    if surface.encryption is not interface.encrypted:
        return None
    return interface.encrypted


def _store_encryption(store: DataStore, surface: AttackSurface | None) -> SecurityStatus | None:
    if surface is None:
        return store.encrypted
    if surface.component not in {store.id, store.component}:
        return None
    return store.encrypted


def _component_encryption(
    model: CanonicalModel,
    component_id: str,
    surface: AttackSurface | None,
) -> SecurityStatus | None:
    if surface is not None:
        if surface.component != component_id:
            return None
        if surface.interface:
            bound = next((item for item in model.interfaces if item.id == surface.interface), None)
            if bound is None or bound.component != component_id:
                return None
        return surface.encryption
    collected = [item.encrypted for item in model.interfaces if item.component == component_id]
    if not collected:
        return None
    unique = set(collected)
    if len(unique) != 1:
        return None
    return unique.pop()


def _looks_like_interface(target: str) -> bool:
    lowered = target.lower()
    return "interface" in lowered or lowered.startswith("if")


def _blob(*parts: str) -> str:
    return " ".join(parts).lower()
