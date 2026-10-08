from app.ai.validator import (
    validate_ai_attack_path,
    validate_ai_test_proposal,
    validate_ai_threat_proposal,
)
from app.model.canonical import CanonicalModel
from app.model.entities import AttackSurface, Component, Interface
from app.model.enums import (
    ComponentType,
    ExposureLevel,
    InterfaceType,
    PrivilegeLevel,
    SecurityStatus,
    TrustLevel,
)
from tests.ai.conftest import sample_model, valid_threat_payload


def _model_with_encryption(status: SecurityStatus, protocol: str) -> CanonicalModel:
    model = sample_model()
    interface = model.interfaces[0].model_copy(update={"encrypted": status, "protocol": protocol, "name": protocol})
    surface = model.attack_surfaces[0].model_copy(update={"encryption": status, "protocol": protocol, "name": protocol})
    return model.model_copy(update={"interfaces": [interface], "attack_surfaces": [surface]})


def test_valid_proposal() -> None:
    item, err = validate_ai_threat_proposal(sample_model(), valid_threat_payload())
    assert err is None
    assert item is not None
    assert item.evidence_refs == ["e1"]


def test_invalid_evidence_rejected() -> None:
    _, err = validate_ai_threat_proposal(sample_model(), valid_threat_payload(evidence_refs=["ev_999"]))
    assert err is not None and err.code == "invalid_evidence"
    _, err2 = validate_ai_threat_proposal(
        sample_model(), valid_threat_payload(evidence_refs=["e1: Cloud --> MQTT"])
    )
    assert err2 is not None and err2.code == "invalid_evidence"


def test_invented_ids_rejected() -> None:
    model = sample_model()
    _, ghost = validate_ai_threat_proposal(model, valid_threat_payload(target="ghost"))
    assert ghost is not None and ghost.code == "invented_component"
    _, iface = validate_ai_threat_proposal(model, valid_threat_payload(target="if_missing"))
    assert iface is not None and iface.code == "invented_interface"
    _, surface = validate_ai_threat_proposal(model, valid_threat_payload(attack_surface="as_nope"))
    assert surface is not None and surface.code == "invented_attack_surface"


def test_invalid_framework_and_test_type() -> None:
    _, err = validate_ai_threat_proposal(sample_model(), valid_threat_payload(framework="OWASP"))
    assert err is not None and err.code == "invalid_framework"
    _, terr = validate_ai_test_proposal(
        sample_model(),
        {
            "threat": "thr1",
            "type": "exploit",
            "target": "MQTT",
            "objective": "Check auth",
            "expected_behavior": "recorded",
            "rationale": "r",
            "evidence_refs": ["e1"],
        },
    )
    assert terr is not None and terr.code == "invalid_test_type"


def test_dangerous_test_rejected() -> None:
    _, err = validate_ai_test_proposal(
        sample_model(),
        {
            "threat": "thr1",
            "type": "property",
            "target": "MQTT",
            "objective": "Flood until the broker crashes",
            "expected_behavior": "crash",
            "rationale": "DoS",
            "evidence_refs": ["e1"],
        },
    )
    assert err is not None and err.code == "dangerous_test"


def test_unknown_property_wording_rejected() -> None:
    _, auth = validate_ai_threat_proposal(
        sample_model(),
        valid_threat_payload(description="The interface is unauthenticated."),
    )
    assert auth is not None and auth.code == "unknown_semantics"
    _, enc = validate_ai_threat_proposal(
        sample_model(),
        valid_threat_payload(description="The MQTT channel is unencrypted."),
    )
    assert enc is not None and enc.code == "unknown_semantics"
    _, priv = validate_ai_threat_proposal(
        sample_model(),
        valid_threat_payload(rationale="The attacker can escalate to kernel privileges."),
    )
    assert priv is not None and priv.code == "unknown_semantics"


def test_unencrypted_allowed_when_encryption_disabled() -> None:
    item, err = validate_ai_threat_proposal(
        _model_with_encryption(SecurityStatus.disabled, "HTTP"),
        valid_threat_payload(description="The HTTP channel is unencrypted."),
    )
    assert err is None
    assert item is not None


def test_unencrypted_contradicts_enabled_encryption() -> None:
    _, err = validate_ai_threat_proposal(
        _model_with_encryption(SecurityStatus.enabled, "HTTPS"),
        valid_threat_payload(description="The HTTPS channel is unencrypted."),
    )
    assert err is not None
    assert err.code == "contradicted_property"
    assert err.code != "unknown_semantics"


def _iface(iid: str, protocol: str, encrypted: SecurityStatus) -> Interface:
    return Interface(
        id=iid,
        name=protocol,
        type=InterfaceType.network,
        protocol=protocol,
        encrypted=encrypted,
        authenticated=SecurityStatus.unknown,
        exposure=ExposureLevel.external,
        component="App",
        evidence=["e1"],
    )


def _surface(sid: str, protocol: str, encryption: SecurityStatus, interface: str | None) -> AttackSurface:
    return AttackSurface(
        id=sid,
        name=protocol,
        category=InterfaceType.network,
        interface=interface,
        component="App",
        exposure=ExposureLevel.external,
        protocol=protocol,
        authentication=SecurityStatus.unknown,
        encryption=encryption,
        input=True,
        output=False,
        evidence=["e1"],
        confidence=0.7,
    )


def _app_component(*interface_ids: str) -> Component:
    return Component(
        id="App",
        name="App",
        type=ComponentType.service,
        privilege_level=PrivilegeLevel.unknown,
        trust_level=TrustLevel.unknown,
        evidence=["e1"],
        interfaces=list(interface_ids),
    )


def _dual_app_model() -> CanonicalModel:
    model = sample_model()
    http = _iface("if_http", "HTTP", SecurityStatus.disabled)
    https = _iface("if_https", "HTTPS", SecurityStatus.enabled)
    return model.model_copy(
        update={
            "components": [*model.components, _app_component("if_http", "if_https")],
            "interfaces": [*model.interfaces, http, https],
            "attack_surfaces": [
                *model.attack_surfaces,
                _surface("as_http", "HTTP", SecurityStatus.disabled, "if_http"),
                _surface("as_https", "HTTPS", SecurityStatus.enabled, "if_https"),
            ],
        }
    )


def _http_plus_unknown_surface_model() -> CanonicalModel:
    model = sample_model()
    http = _iface("if_http", "HTTP", SecurityStatus.disabled)
    return model.model_copy(
        update={
            "components": [*model.components, _app_component("if_http")],
            "interfaces": [*model.interfaces, http],
            "attack_surfaces": [
                *model.attack_surfaces,
                _surface("as_http", "HTTP", SecurityStatus.disabled, "if_http"),
                _surface("as_misc", "MISC", SecurityStatus.unknown, None),
            ],
        }
    )


def test_unencrypted_component_mixed_interfaces_is_unknown() -> None:
    _, err = validate_ai_threat_proposal(
        _dual_app_model(),
        valid_threat_payload(
            target="App",
            attack_surface=None,
            description="The channel is unencrypted.",
        ),
    )
    assert err is not None and err.code == "unknown_semantics"


def test_unencrypted_component_surface_uses_matching_http() -> None:
    item, err = validate_ai_threat_proposal(
        _dual_app_model(),
        valid_threat_payload(
            target="App",
            attack_surface="as_http",
            description="The HTTP channel is unencrypted.",
        ),
    )
    assert err is None and item is not None


def test_unencrypted_conflicting_https_target_and_http_surface() -> None:
    _, err = validate_ai_threat_proposal(
        _dual_app_model(),
        valid_threat_payload(
            target="if_https",
            attack_surface="as_http",
            description="The HTTPS channel is unencrypted.",
        ),
    )
    assert err is not None and err.code == "unknown_semantics"


def test_unencrypted_matching_http_interface_and_surface() -> None:
    item, err = validate_ai_threat_proposal(
        _dual_app_model(),
        valid_threat_payload(
            target="if_http",
            attack_surface="as_http",
            description="The HTTP channel is unencrypted.",
        ),
    )
    assert err is None and item is not None


def test_unencrypted_https_surface_is_contradicted() -> None:
    _, err = validate_ai_threat_proposal(
        _dual_app_model(),
        valid_threat_payload(
            target="App",
            attack_surface="as_https",
            description="The channel is unencrypted.",
        ),
    )
    assert err is not None and err.code == "contradicted_property"


def test_unencrypted_specific_interface_target() -> None:
    model = _dual_app_model()
    item, err = validate_ai_threat_proposal(
        model,
        valid_threat_payload(
            target="if_http",
            attack_surface=None,
            description="The HTTP channel is unencrypted.",
        ),
    )
    assert err is None and item is not None
    _, https_err = validate_ai_threat_proposal(
        model,
        valid_threat_payload(
            target="if_https",
            attack_surface=None,
            description="The HTTPS channel is unencrypted.",
        ),
    )
    assert https_err is not None and https_err.code == "contradicted_property"


def test_unencrypted_unrelated_unknown_surface_does_not_veto_component() -> None:
    item, err = validate_ai_threat_proposal(
        _http_plus_unknown_surface_model(),
        valid_threat_payload(
            target="App",
            attack_surface=None,
            description="The HTTP channel is unencrypted.",
        ),
    )
    assert err is None and item is not None
    allowed, allowed_err = validate_ai_threat_proposal(
        _http_plus_unknown_surface_model(),
        valid_threat_payload(
            target="App",
            attack_surface="as_http",
            description="The HTTP channel is unencrypted.",
        ),
    )
    assert allowed_err is None and allowed is not None


def test_evidence_refs_do_not_change_encryption_resolution() -> None:
    payload = valid_threat_payload(
        target="if_https",
        attack_surface=None,
        description="The HTTPS channel is unencrypted.",
        evidence_refs=["e1"],
    )
    _, with_ev = validate_ai_threat_proposal(_dual_app_model(), payload)
    payload_no_ev = dict(payload)
    payload_no_ev["evidence_refs"] = []
    _, without_ev = validate_ai_threat_proposal(_dual_app_model(), payload_no_ev)
    assert with_ev is not None and without_ev is not None
    assert with_ev.code == without_ev.code == "contradicted_property"


def test_unencrypted_unresolved_target_still_unknown() -> None:
    isolated = Component(
        id="Isolated",
        name="Isolated",
        type=ComponentType.service,
        privilege_level=PrivilegeLevel.unknown,
        trust_level=TrustLevel.unknown,
        evidence=["e1"],
        interfaces=[],
    )
    model = sample_model()
    model = model.model_copy(update={"components": [*model.components, isolated]})
    _, err = validate_ai_threat_proposal(
        model,
        valid_threat_payload(
            target="Isolated",
            attack_surface=None,
            description="The channel is unencrypted.",
        ),
    )
    assert err is not None and err.code == "unknown_semantics"


def test_invalid_status_and_duplicate() -> None:
    _, status = validate_ai_threat_proposal(
        sample_model(),
        valid_threat_payload(rationale="This is a confirmed vulnerability."),
    )
    assert status is not None and status.code == "invalid_status"
    _, dup = validate_ai_threat_proposal(
        sample_model(),
        valid_threat_payload(category="Spoofing", title="Existing MQTT spoofing"),
    )
    assert dup is not None and dup.code == "duplicate_proposal"


def test_attack_path_requires_existing_threat() -> None:
    item, err = validate_ai_attack_path(
        sample_model(),
        {
            "threat": "thr1",
            "goal": "Reach firmware update from MQTT",
            "steps": ["Reach MQTT", "Influence update manager"],
            "logic": "AND",
            "assumptions": ["Update authenticity requires validation."],
            "evidence_refs": ["e1"],
        },
    )
    assert err is None and item is not None
    _, missing = validate_ai_attack_path(
        sample_model(),
        {
            "threat": "thr_missing",
            "goal": "x",
            "steps": ["a"],
            "logic": "OR",
            "evidence_refs": ["e1"],
        },
    )
    assert missing is not None and missing.code == "invented_threat"


def test_attack_path_string_assumptions_is_schema_failure() -> None:
    _, err = validate_ai_attack_path(
        sample_model(),
        {
            "threat": "thr1",
            "goal": "Reach firmware update from MQTT",
            "steps": ["Reach MQTT", "Influence update manager"],
            "logic": "AND",
            "assumptions": "The firmware update mechanism has implementation flaws.",
            "evidence_refs": ["e1"],
        },
    )
    assert err is not None
    assert err.code == "schema_validation_failure"
    assert "assumptions" in err.message


def test_string_inputs_is_schema_failure_not_invalid_test_type() -> None:
    _, err = validate_ai_test_proposal(
        sample_model(),
        {
            "threat": "thr1",
            "type": "fuzz",
            "target": "MQTT",
            "objective": "Fuzz MQTT payloads",
            "inputs": "A stream of mutated MQTT and oversized payloads.",
            "expected_behavior": "recorded",
            "rationale": "r",
            "evidence_refs": ["e1"],
        },
    )
    assert err is not None
    assert err.code == "schema_validation_failure"
    assert err.code != "invalid_test_type"
    assert "inputs" in err.message


def test_unencrypted_path_uses_canonical_http_disabled_threat() -> None:
    item, err = validate_ai_attack_path(
        _model_with_encryption(SecurityStatus.disabled, "HTTP"),
        {
            "threat": "thr1",
            "goal": "Observe cleartext HTTP",
            "steps": ["Reach the HTTP service", "Observe unencrypted traffic"],
            "logic": "AND",
            "assumptions": ["The client is on the same network."],
            "evidence_refs": ["e1"],
        },
    )
    assert err is None and item is not None


def test_unencrypted_test_on_mixed_component_is_unknown() -> None:
    _, err = validate_ai_test_proposal(
        _dual_app_model(),
        {
            "threat": "thr1",
            "type": "property",
            "target": "App",
            "objective": "Determine whether App traffic is unencrypted.",
            "expected_behavior": "recorded",
            "rationale": "Mixed HTTP and HTTPS interfaces.",
            "evidence_refs": ["e1"],
        },
    )
    assert err is not None and err.code == "unknown_semantics"
