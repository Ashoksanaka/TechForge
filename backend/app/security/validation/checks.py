from __future__ import annotations

from dataclasses import dataclass, field

from app.model.canonical import CanonicalModel
from app.model.entities import AttackSurface, DataStore, Interface, SecurityProperty
from app.model.enums import PrivilegeLevel, SecurityStatus, TestStatus
from app.model.threats import SecurityTest, Threat


@dataclass
class CheckOutcome:
    status: TestStatus
    observations: list[str] = field(default_factory=list)
    artifacts: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    coverage: float | None = None


def evaluate_local_check(model: CanonicalModel, test: SecurityTest) -> CheckOutcome:
    threat = _threat(model, test)
    surface = _surface(model, threat)
    interface = _interface(model, test, surface)
    store = _store(model, test)
    objective = test.objective.lower()
    artifacts = _base_artifacts(test, surface, interface, store)

    if "requires authentication" in objective or "invalid or unrecognized client credentials" in objective:
        return _status_check(
            _auth_status(interface, surface, model, test),
            test,
            check="authentication",
            artifacts=artifacts,
            interface=interface,
            surface=surface,
            property_name="authentication",
        )
    if "confidentiality protection" in objective or "encryption" in objective:
        return _status_check(
            _enc_status(interface, surface, store, model, test),
            test,
            check="encryption",
            artifacts=artifacts,
            interface=interface,
            surface=surface,
            store=store,
            property_name="encryption",
        )
    if "debug-lock" in objective or "unauthorized debug" in objective:
        return _property_check(model, test, artifacts, ("debug_lock", "debug-lock", "jtag_lock"))
    if "unsigned" in objective or "firmware update" in objective or "firmware package" in objective:
        return _property_check(
            model,
            test,
            artifacts,
            ("firmware_signature", "firmware_authenticity", "signature_verification"),
        )
    if "storage protection" in objective or "unauthorized read or modification" in objective:
        if store is not None:
            return _status_check(
                store.encrypted,
                test,
                check="storage_encryption",
                artifacts=[*artifacts, f"datastore:{store.id}"],
                store=store,
                property_name="encryption",
            )
        return _property_check(model, test, artifacts, ("storage_protection", "firmware_storage_protection"))
    if "lower-privileged" in objective or "authorization" in objective or "privileged commands" in objective:
        return _authorization_check(model, test, artifacts)
    if "malformed" in objective or "unauthorized peripheral" in objective:
        return _property_check(model, test, artifacts, ("input_validation", "malformed_rejection"))
    if "resource-limit" in objective or "timeout/recovery" in objective:
        return _property_check(model, test, artifacts, ("resource_limits", "connection_limits"))
    return CheckOutcome(
        status=TestStatus.inconclusive,
        observations=[
            "No local model check matches this objective, or the required evidence was not available."
        ],
        artifacts=[*artifacts, "check:unmatched"],
        evidence=_merge_evidence(test.evidence),
        coverage=0.0,
    )


def _status_check(
    status: SecurityStatus | None,
    test: SecurityTest,
    *,
    check: str,
    artifacts: list[str],
    interface: Interface | None = None,
    surface: AttackSurface | None = None,
    store: DataStore | None = None,
    property_name: str | None = None,
) -> CheckOutcome:
    artifacts = [*artifacts, f"check:{check}"]
    evidence = _merge_evidence(test.evidence)
    if interface:
        evidence = _merge_evidence(evidence, interface.evidence)
        artifacts.append(f"interface:{interface.id}")
    if surface:
        evidence = _merge_evidence(evidence, surface.evidence)
        artifacts.append(f"surface:{surface.id}")
    if store:
        evidence = _merge_evidence(evidence, store.evidence)
    if status is SecurityStatus.enabled:
        return CheckOutcome(
            status=TestStatus.passed,
            observations=[f"Explicit {check} status is enabled."],
            artifacts=artifacts,
            evidence=evidence,
            coverage=1.0,
        )
    if status is SecurityStatus.disabled:
        return CheckOutcome(
            status=TestStatus.failed,
            observations=[f"Explicit {check} status is disabled."],
            artifacts=artifacts,
            evidence=evidence,
            coverage=1.0,
        )
    return CheckOutcome(
        status=TestStatus.inconclusive,
        observations=[
            f"Required {check} evidence was not available or remains unknown; the test is not treated as pass or fail."
        ],
        artifacts=artifacts + ([f"property:{property_name}"] if property_name else []),
        evidence=evidence,
        coverage=0.0,
    )


def _property_check(
    model: CanonicalModel,
    test: SecurityTest,
    artifacts: list[str],
    names: tuple[str, ...],
) -> CheckOutcome:
    prop = _find_property(model, test, names)
    if prop is None:
        return CheckOutcome(
            status=TestStatus.inconclusive,
            observations=["The required evidence was not available in the canonical model."],
            artifacts=[*artifacts, f"check:{names[0]}"],
            evidence=_merge_evidence(test.evidence),
            coverage=0.0,
        )
    mapped = _value_to_status(prop.value)
    artifacts = [*artifacts, f"check:{names[0]}", f"property:{prop.id}"]
    evidence = _merge_evidence(test.evidence, prop.evidence)
    if mapped is SecurityStatus.enabled:
        return CheckOutcome(
            status=TestStatus.passed,
            observations=[f"Security property {prop.name} is explicitly {prop.value}."],
            artifacts=artifacts,
            evidence=evidence,
            coverage=1.0,
        )
    if mapped is SecurityStatus.disabled:
        return CheckOutcome(
            status=TestStatus.failed,
            observations=[f"Security property {prop.name} is explicitly {prop.value}."],
            artifacts=artifacts,
            evidence=evidence,
            coverage=1.0,
        )
    return CheckOutcome(
        status=TestStatus.inconclusive,
        observations=[f"Security property {prop.name} does not provide a conclusive enabled/disabled value."],
        artifacts=artifacts,
        evidence=evidence,
        coverage=0.0,
    )


def _authorization_check(model: CanonicalModel, test: SecurityTest, artifacts: list[str]) -> CheckOutcome:
    component = next((item for item in model.components if item.id == test.target), None)
    if component is not None and component.privilege_level is PrivilegeLevel.unknown:
        prop = _find_property(model, test, ("authorization", "authorization_enforced", "access_control"))
        if prop is None:
            return CheckOutcome(
                status=TestStatus.inconclusive,
                observations=[
                    "Privilege level is unknown and no explicit authorization property is recorded; elevation is not assumed."
                ],
                artifacts=[*artifacts, "check:authorization", f"component:{component.id}"],
                evidence=_merge_evidence(test.evidence, component.evidence),
                coverage=0.0,
            )
    return _property_check(model, test, artifacts, ("authorization", "authorization_enforced", "access_control"))


def _auth_status(
    interface: Interface | None,
    surface: AttackSurface | None,
    model: CanonicalModel,
    test: SecurityTest,
) -> SecurityStatus | None:
    if interface is not None and interface.authenticated is not SecurityStatus.unknown:
        return interface.authenticated
    if surface is not None and surface.authentication is not SecurityStatus.unknown:
        return surface.authentication
    prop = _find_property(model, test, ("authentication",))
    if prop is not None:
        return _value_to_status(prop.value)
    if interface is not None:
        return interface.authenticated
    if surface is not None:
        return surface.authentication
    return None


def _enc_status(
    interface: Interface | None,
    surface: AttackSurface | None,
    store: DataStore | None,
    model: CanonicalModel,
    test: SecurityTest,
) -> SecurityStatus | None:
    if interface is not None and interface.encrypted is not SecurityStatus.unknown:
        return interface.encrypted
    if surface is not None and surface.encryption is not SecurityStatus.unknown:
        return surface.encryption
    if store is not None and store.encrypted is not SecurityStatus.unknown:
        return store.encrypted
    prop = _find_property(model, test, ("encryption", "confidentiality"))
    if prop is not None:
        return _value_to_status(prop.value)
    if interface is not None:
        return interface.encrypted
    if surface is not None:
        return surface.encryption
    if store is not None:
        return store.encrypted
    return None


def _value_to_status(value: str) -> SecurityStatus | None:
    lowered = value.lower()
    if lowered in {"enabled", "true", "protected", "required"}:
        return SecurityStatus.enabled
    if lowered in {"disabled", "false", "unprotected"}:
        return SecurityStatus.disabled
    if lowered in {"unknown"}:
        return SecurityStatus.unknown
    return None


def _find_property(model: CanonicalModel, test: SecurityTest, names: tuple[str, ...]) -> SecurityProperty | None:
    wanted = {name.lower().replace("-", "_") for name in names}
    threat = _threat(model, test)
    targets = {test.target}
    if threat and threat.attack_surface:
        targets.add(threat.attack_surface)
        surface = _surface(model, threat)
        if surface:
            if surface.interface:
                targets.add(surface.interface)
            targets.add(surface.component)
    for prop in model.security_properties:
        if prop.name.lower().replace("-", "_") not in wanted:
            continue
        if prop.target in targets:
            return prop
    for prop in model.security_properties:
        if prop.name.lower().replace("-", "_") in wanted:
            return prop
    return None


def _threat(model: CanonicalModel, test: SecurityTest) -> Threat | None:
    return next((item for item in model.threats if item.id == test.threat), None)


def _surface(model: CanonicalModel, threat: Threat | None) -> AttackSurface | None:
    if threat is None or not threat.attack_surface:
        return None
    return next((item for item in model.attack_surfaces if item.id == threat.attack_surface), None)


def _interface(model: CanonicalModel, test: SecurityTest, surface: AttackSurface | None) -> Interface | None:
    if surface and surface.interface:
        found = next((item for item in model.interfaces if item.id == surface.interface), None)
        if found:
            return found
    matches = [item for item in model.interfaces if item.component == test.target]
    if len(matches) == 1:
        return matches[0]
    if surface and surface.protocol:
        proto = next((item for item in matches if (item.protocol or "") == surface.protocol), None)
        if proto:
            return proto
    return matches[0] if matches else None


def _store(model: CanonicalModel, test: SecurityTest) -> DataStore | None:
    return next((item for item in model.data_stores if item.component == test.target or item.id == test.target), None)


def _base_artifacts(
    test: SecurityTest,
    surface: AttackSurface | None,
    interface: Interface | None,
    store: DataStore | None,
) -> list[str]:
    items = [f"test:{test.id}", f"target:{test.target}"]
    if surface:
        items.append(f"surface:{surface.id}")
    if interface:
        items.append(f"interface:{interface.id}")
    if store:
        items.append(f"datastore:{store.id}")
    return items


def _merge_evidence(*groups: list[str]) -> list[str]:
    seen: list[str] = []
    for group in groups:
        for item in group:
            if item not in seen:
                seen.append(item)
    return seen
