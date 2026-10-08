from __future__ import annotations

from dataclasses import dataclass

from app.model.entities import AttackSurface
from app.model.enums import ExposureLevel, PrivilegeLevel, SecurityStatus, TestType, ThreatFramework
from app.model.threats import Threat


@dataclass(frozen=True)
class TestDraft:
    type: TestType
    objective: str
    expected_behavior: str
    inputs: tuple[str, ...]
    path_hint: str | None = None


def drafts_for_threat(
    threat: Threat,
    surface: AttackSurface | None,
    label: str,
    privilege: PrivilegeLevel | None = None,
) -> list[TestDraft]:
    drafts: list[TestDraft] = []
    auth_unknown = surface is None or surface.authentication is SecurityStatus.unknown
    enc_unknown = surface is None or surface.encryption is SecurityStatus.unknown
    exposure_unknown = surface is None or surface.exposure is ExposureLevel.unknown
    privilege_unknown = privilege is None or privilege is PrivilegeLevel.unknown
    if privilege_unknown and threat.category in {"Elevation of Privilege", "privileged_interaction"}:
        return []

    if threat.framework is ThreatFramework.STRIDE:
        drafts.extend(_stride_drafts(threat.category, label, exposure_unknown))
    else:
        drafts.extend(_embedded_drafts(threat.category, label))

    if auth_unknown and threat.category in {"Spoofing", "jtag", "uart", "debug_interface"}:
        drafts.insert(
            0,
            TestDraft(
                type=TestType.property,
                objective=f"Verify whether the {label} interface requires authentication.",
                expected_behavior="The observed authentication requirement is recorded; unauthorized access is rejected if authentication is required.",
                inputs=("unauthenticated access attempt", "unknown identity"),
                path_hint="credential",
            ),
        )
    if enc_unknown and threat.category in {"Information Disclosure", "sensitive_data", "Tampering"}:
        drafts.append(
            TestDraft(
                type=TestType.static,
                objective=f"Verify whether confidentiality protection is applied to the {label} communication or storage channel.",
                expected_behavior="The confidentiality mechanism in use is identified, or its absence is recorded without assuming the channel is unprotected.",
                inputs=("channel or storage configuration",),
                path_hint="Observe",
            ),
        )
    return _unique(drafts)


def _stride_drafts(
    category: str,
    label: str,
    exposure_unknown: bool,
) -> list[TestDraft]:
    reach = "the interface" if exposure_unknown else f"the {label} path"
    if category == "Spoofing":
        return [
            TestDraft(
                type=TestType.property,
                objective=f"Determine whether the {label} service rejects connection attempts using invalid or unrecognized client credentials.",
                expected_behavior="Connection or session establishment using an invalid or unknown identity is rejected.",
                inputs=("invalid credential", "unknown device identifier"),
                path_hint="credentials",
            )
        ]
    if category == "Tampering":
        return [
            TestDraft(
                type=TestType.property,
                objective=f"Determine whether modified {label} messages or packages are rejected before they are accepted as valid.",
                expected_behavior="A modified message, invalid integrity value, or altered package is rejected.",
                inputs=("modified message", "invalid integrity value"),
                path_hint="Modify",
            )
        ]
    if category == "Information Disclosure":
        return [
            TestDraft(
                type=TestType.property,
                objective=f"Determine whether unauthorized clients can read sensitive data associated with {label}.",
                expected_behavior="Unauthorized read attempts are rejected and sensitive data is not returned.",
                inputs=("unauthorized client identity", "read request"),
                path_hint="Access",
            )
        ]
    if category == "Denial of Service":
        return [
            TestDraft(
                type=TestType.static,
                objective=f"Verify resource-limit and timeout/recovery configuration for {label} without applying unbounded load.",
                expected_behavior="Documented connection or resource limits and recovery/timeout settings are present and internally consistent.",
                inputs=("resource-limit configuration", "timeout configuration"),
                path_hint="Exhaust",
            ),
            TestDraft(
                type=TestType.property,
                objective=f"Determine whether {reach} safely rejects a bounded set of malformed {label} messages.",
                expected_behavior="Malformed inputs in a bounded set are rejected without process crash; no unbounded flooding is performed.",
                inputs=("bounded malformed messages", "boundary-length messages", "invalid field combinations"),
                path_hint="Flood",
            ),
        ]
    if category == "Repudiation":
        return [
            TestDraft(
                type=TestType.property,
                objective=f"Determine whether a security-relevant {label} action produces an audit record with identity, action, and time.",
                expected_behavior="An audit record is generated and contains required identity, action, and time information.",
                inputs=("security-relevant action",),
                path_hint="accountability",
            )
        ]
    if category == "Elevation of Privilege":
        return [
            TestDraft(
                type=TestType.property,
                objective="Determine whether a lower-privileged actor is denied privileged operations.",
                expected_behavior="Privileged operations invoked by a lower-privileged identity are denied.",
                inputs=("lower-privilege identity", "privileged command"),
                path_hint="privileged",
            )
        ]
    return []


def _embedded_drafts(category: str, label: str) -> list[TestDraft]:
    if category in {"jtag", "debug_interface"}:
        return [
            TestDraft(
                type=TestType.static,
                objective="Verify production debug-lock configuration and that the debug interface state matches the intended configuration.",
                expected_behavior="The recorded debug-lock or disablement configuration matches the intended production state.",
                inputs=("debug-lock configuration", "intended production debug state"),
                path_hint="debug",
            ),
            TestDraft(
                type=TestType.property,
                objective="Determine whether unauthorized debug access is rejected.",
                expected_behavior="Unauthorized debug sessions are rejected or remain locked.",
                inputs=("unauthorized debug access attempt",),
                path_hint="debug",
            ),
        ]
    if category == "uart":
        return [
            TestDraft(
                type=TestType.property,
                objective="Determine whether the UART console requires authorization for privileged commands.",
                expected_behavior="Privileged console commands are denied without authorization.",
                inputs=("unauthorized console command",),
                path_hint="console",
            ),
            TestDraft(
                type=TestType.property,
                objective="Determine whether the UART console exposes sensitive information without authorization.",
                expected_behavior="Sensitive data is not written to unauthorized console output.",
                inputs=("unauthorized console session",),
                path_hint="console",
            ),
        ]
    if category == "peripheral_bus":
        return [
            TestDraft(
                type=TestType.fuzz,
                objective=f"Determine whether {label} rejects a bounded set of malformed or unauthorized peripheral commands.",
                expected_behavior="Malformed or unauthorized commands are rejected; addressing behavior matches the expected device.",
                inputs=("bounded malformed messages", "unauthorized command", "unexpected device address"),
                path_hint="inject",
            )
        ]
    if category == "firmware_update":
        return [
            TestDraft(
                type=TestType.property,
                objective="Determine whether unsigned, modified, or unauthorized firmware update requests are rejected before installation.",
                expected_behavior="Unsigned or modified firmware packages and unauthorized update requests are rejected.",
                inputs=("unsigned firmware package", "modified firmware package", "unauthorized update request"),
                path_hint="firmware",
            ),
            TestDraft(
                type=TestType.property,
                objective="Determine whether firmware update policy rejects a wrong-version package when a version policy is recorded.",
                expected_behavior="A wrong-version package is rejected if a version policy exists; otherwise the absence of that policy is recorded.",
                inputs=("wrong-version firmware package", "recorded version policy"),
                path_hint="firmware",
            ),
        ]
    if category in {"firmware_storage", "sensitive_data"}:
        return [
            TestDraft(
                type=TestType.static,
                objective="Verify firmware storage protection configuration and that unauthorized read or modification is rejected.",
                expected_behavior="Unauthorized storage read or write is denied and integrity or protection configuration is present.",
                inputs=("unauthorized read", "unauthorized write", "storage protection configuration"),
                path_hint="storage",
            )
        ]
    if category == "privileged_interaction":
        return [
            TestDraft(
                type=TestType.property,
                objective="Determine whether a lower-privileged actor is denied privileged hardware or software interaction.",
                expected_behavior="Privileged operations invoked by a lower-privileged identity are denied.",
                inputs=("lower-privilege identity", "privileged command"),
                path_hint="privileged",
            )
        ]
    if category == "physical_access":
        return [
            TestDraft(
                type=TestType.static,
                objective=f"Verify intended physical or connector-access controls for {label} without assuming remote reachability.",
                expected_behavior="Documented physical-access or connector configuration matches the intended production state.",
                inputs=("physical-access policy", "connector configuration"),
                path_hint="physical",
            )
        ]
    return []


def _unique(drafts: list[TestDraft]) -> list[TestDraft]:
    seen: set[str] = set()
    result: list[TestDraft] = []
    for draft in drafts:
        if draft.objective in seen:
            continue
        seen.add(draft.objective)
        result.append(draft)
    return result
