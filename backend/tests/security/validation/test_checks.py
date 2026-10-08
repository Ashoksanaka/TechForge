from app.model.canonical import CanonicalModel, System
from app.model.entities import AttackSurface, Component, DataStore, Interface, SecurityProperty
from app.model.enums import (
    ComponentType,
    ExposureLevel,
    ExtractionMethod,
    InterfaceType,
    PrivilegeLevel,
    SecurityStatus,
    SourceType,
    TestStatus,
    TestType,
    TrustLevel,
)
from app.model.evidence import Evidence, EvidenceLocation
from app.model.threats import SecurityTest
from app.security.validation.checks import evaluate_local_check


def _model(**kwargs) -> CanonicalModel:
    kwargs.setdefault(
        "components",
        [
            Component(
                id="MQTT",
                name="MQTT Service",
                type=ComponentType.service,
                privilege_level=PrivilegeLevel.unknown,
                trust_level=TrustLevel.unknown,
                evidence=["e1"],
                interfaces=["if1"],
            )
        ],
    )
    return CanonicalModel(
        system=System(id="system", name="t", version="1"),
        evidence=[
            Evidence(
                id="e1",
                source_type=SourceType.architecture,
                artifact="t.mmd",
                location=EvidenceLocation(line_start=1, line_end=1),
                extraction_method=ExtractionMethod.parser,
                confidence=0.8,
            )
        ],
        **kwargs,
    )


def _iface(authenticated: SecurityStatus, encrypted: SecurityStatus) -> Interface:
    return Interface(
        id="if1",
        name="MQTT",
        type=InterfaceType.network,
        protocol="MQTT",
        encrypted=encrypted,
        authenticated=authenticated,
        exposure=ExposureLevel.external,
        component="MQTT",
        evidence=["e1"],
    )


def _surface(authentication: SecurityStatus, encryption: SecurityStatus) -> AttackSurface:
    return AttackSurface(
        id="as1",
        name="MQTT",
        category=InterfaceType.network,
        interface="if1",
        component="MQTT",
        exposure=ExposureLevel.external,
        protocol="MQTT",
        authentication=authentication,
        encryption=encryption,
        input=True,
        output=False,
        evidence=["e1"],
        confidence=0.7,
    )


def _test(objective: str, target: str = "MQTT") -> SecurityTest:
    return SecurityTest(
        id="st_auth",
        threat="thr1",
        type=TestType.property,
        target=target,
        objective=objective,
        expected_behavior="observable",
        status=TestStatus.not_run,
        evidence=["e1"],
    )


def test_authentication_pass_fail_unknown() -> None:
    auth_obj = "Verify whether the MQTT interface requires authentication."
    passed = evaluate_local_check(
        _model(
            interfaces=[_iface(SecurityStatus.enabled, SecurityStatus.unknown)],
            attack_surfaces=[_surface(SecurityStatus.enabled, SecurityStatus.unknown)],
        ),
        _test(auth_obj),
    )
    assert passed.status is TestStatus.passed
    assert passed.coverage == 1.0
    failed = evaluate_local_check(
        _model(
            interfaces=[_iface(SecurityStatus.disabled, SecurityStatus.unknown)],
            attack_surfaces=[_surface(SecurityStatus.disabled, SecurityStatus.unknown)],
        ),
        _test(auth_obj),
    )
    assert failed.status is TestStatus.failed
    unknown = evaluate_local_check(
        _model(
            interfaces=[_iface(SecurityStatus.unknown, SecurityStatus.unknown)],
            attack_surfaces=[_surface(SecurityStatus.unknown, SecurityStatus.unknown)],
        ),
        _test(auth_obj),
    )
    assert unknown.status is TestStatus.inconclusive
    assert unknown.coverage == 0.0
    assert "not available" in " ".join(unknown.observations).lower() or "unknown" in " ".join(unknown.observations).lower()


def test_encryption_pass_fail_unknown() -> None:
    obj = "Verify whether confidentiality protection is applied to the MQTT communication or storage channel."
    passed = evaluate_local_check(
        _model(interfaces=[_iface(SecurityStatus.unknown, SecurityStatus.enabled)]),
        _test(obj),
    )
    assert passed.status is TestStatus.passed
    failed = evaluate_local_check(
        _model(interfaces=[_iface(SecurityStatus.unknown, SecurityStatus.disabled)]),
        _test(obj),
    )
    assert failed.status is TestStatus.failed
    unknown = evaluate_local_check(
        _model(interfaces=[_iface(SecurityStatus.unknown, SecurityStatus.unknown)]),
        _test(obj),
    )
    assert unknown.status is TestStatus.inconclusive


def test_authorization_explicit_and_insufficient() -> None:
    obj = "Determine whether a lower-privileged actor is denied privileged operations."
    supported = evaluate_local_check(
        _model(
            security_properties=[
                SecurityProperty(
                    id="p_authz",
                    name="authorization",
                    target="MQTT",
                    value="enabled",
                    evidence=["e1"],
                    confidence=0.9,
                )
            ]
        ),
        _test(obj),
    )
    assert supported.status is TestStatus.passed
    assert "p_authz" in " ".join(supported.artifacts)
    missing = evaluate_local_check(_model(), _test(obj))
    assert missing.status is TestStatus.inconclusive


def test_firmware_and_debug_properties() -> None:
    fw = evaluate_local_check(
        _model(
            components=[
                Component(
                    id="Update",
                    name="Firmware Update Manager",
                    type=ComponentType.software,
                    privilege_level=PrivilegeLevel.unknown,
                    trust_level=TrustLevel.unknown,
                    evidence=["e1"],
                )
            ],
            security_properties=[
                SecurityProperty(
                    id="p_sig",
                    name="firmware_signature",
                    target="Update",
                    value="enabled",
                    evidence=["e1"],
                    confidence=0.9,
                )
            ],
        ),
        _test("Determine whether unsigned, modified, or unauthorized firmware update requests are rejected before installation.", "Update"),
    )
    assert fw.status is TestStatus.passed
    debug = evaluate_local_check(
        _model(
            components=[
                Component(
                    id="JTAG",
                    name="JTAG",
                    type=ComponentType.hardware,
                    privilege_level=PrivilegeLevel.unknown,
                    trust_level=TrustLevel.unknown,
                    evidence=["e1"],
                )
            ],
            security_properties=[
                SecurityProperty(
                    id="p_lock",
                    name="debug_lock",
                    target="JTAG",
                    value="disabled",
                    evidence=["e1"],
                    confidence=0.9,
                )
            ],
        ),
        _test("Verify production debug-lock configuration and that the debug interface state matches the intended configuration.", "JTAG"),
    )
    assert debug.status is TestStatus.failed


def test_storage_uses_datastore_encryption() -> None:
    outcome = evaluate_local_check(
        _model(
            components=[
                Component(
                    id="Flash",
                    name="Firmware Flash",
                    type=ComponentType.hardware,
                    privilege_level=PrivilegeLevel.unknown,
                    trust_level=TrustLevel.unknown,
                    evidence=["e1"],
                )
            ],
            data_stores=[
                DataStore(
                    id="ds1",
                    name="Flash",
                    type="firmware",
                    component="Flash",
                    encrypted=SecurityStatus.enabled,
                    evidence=["e1"],
                )
            ],
        ),
        _test("Verify firmware storage protection configuration and that unauthorized read or modification is rejected.", "Flash"),
    )
    assert outcome.status is TestStatus.passed
    assert any(item.startswith("datastore:") for item in outcome.artifacts)
