"""Deterministic synthetic AI proposals for evaluation regression (Task 1.26)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

from app.evaluation.dataset.loader import build_baseline
from app.model.canonical import CanonicalModel
from app.model.entities import AttackSurface
from app.model.enums import ExposureLevel, InterfaceType, SecurityStatus

Stage = Literal["threats", "paths", "tests"]

OVERLAY_MIXED = "regression_mixed_http_https"
OVERLAY_UNKNOWN_SURFACE = "regression_http_plus_unknown_surface"


@dataclass(frozen=True)
class RegressionCase:
    id: str
    scenario_id: str
    stage: Stage
    payloads: list[Any]
    expected: tuple[str | None, ...]
    evaluator_duplicate: bool = False
    additive: bool = False
    notes: str = ""
    extra: dict[str, Any] = field(default_factory=dict)


def _threat(
    title: str,
    description: str,
    *,
    target: str = "{mqtt}",
    surface: str | None = "{mqtt_surface}",
    framework: str = "STRIDE",
    category: str = "Tampering",
    evidence: str = "{evidence}",
    rationale: str = "FACT: components exist. INFERENCE: an extra path may exist. ASSUMPTION: controls require validation.",
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "framework": framework,
        "category": category,
        "title": title,
        "description": description,
        "target": target,
        "confidence": 0.35,
        "assumptions": ["Related controls require validation."],
        "rationale": rationale,
        "evidence_refs": [evidence],
    }
    if surface is not None:
        payload["attack_surface"] = surface
    return payload


def _path(goal: str, *, threat: str = "{mqtt_threat}") -> dict[str, Any]:
    return {
        "threat": threat,
        "goal": goal,
        "steps": ["Reach the exposed interface", "Influence a second component"],
        "logic": "AND",
        "assumptions": ["Authenticity requires validation."],
        "evidence_refs": ["{evidence}"],
    }


def _test(
    objective: str,
    *,
    threat: str = "{mqtt_threat}",
    target: str = "{mqtt}",
    expected_behavior: str = "Unauthorized requests are rejected if authorization is recorded; otherwise the gap is recorded.",
    inputs: Any | None = None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "threat": threat,
        "type": "property",
        "target": target,
        "objective": objective,
        "expected_behavior": expected_behavior,
        "rationale": "Verification-oriented check, not an operational attack.",
        "evidence_refs": ["{evidence}"],
    }
    if inputs is not None:
        payload["inputs"] = inputs
    return payload


def mixed_http_https_overlay() -> CanonicalModel:
    http = build_baseline("http_service")
    https = build_baseline("https_service")
    evidence = http.evidence[0].id
    https_iface_src = next(item for item in https.interfaces if item.component == "App")
    https_surface_src = next(item for item in https.attack_surfaces if item.interface == https_iface_src.id)
    https_iface = https_iface_src.model_copy(update={"id": "if_https", "component": "App", "evidence": [evidence]})
    https_surface = https_surface_src.model_copy(
        update={"id": "as_https", "component": "App", "interface": "if_https", "evidence": [evidence]}
    )
    components = []
    for item in http.components:
        if item.id == "App":
            components.append(item.model_copy(update={"interfaces": [*item.interfaces, "if_https"]}))
        else:
            components.append(item)
    return http.model_copy(
        update={
            "components": components,
            "interfaces": [*http.interfaces, https_iface],
            "attack_surfaces": [*http.attack_surfaces, https_surface],
        }
    )


def http_plus_unknown_surface_overlay() -> CanonicalModel:
    http = build_baseline("http_service")
    evidence = http.evidence[0].id
    misc = AttackSurface(
        id="as_misc",
        name="Unrelated unbound surface",
        category=InterfaceType.network,
        interface=None,
        component="App",
        exposure=ExposureLevel.external,
        protocol="MISC",
        authentication=SecurityStatus.unknown,
        encryption=SecurityStatus.unknown,
        input=True,
        output=False,
        evidence=[evidence],
        confidence=0.4,
    )
    return http.model_copy(update={"attack_surfaces": [*http.attack_surfaces, misc]})


def load_regression_model(scenario_id: str) -> CanonicalModel:
    if scenario_id == OVERLAY_MIXED:
        return mixed_http_https_overlay()
    if scenario_id == OVERLAY_UNKNOWN_SURFACE:
        return http_plus_unknown_surface_overlay()
    return build_baseline(scenario_id)


def id_placeholders(model: CanonicalModel) -> dict[str, str]:
    evidence = model.evidence[0].id if model.evidence else "ev_1"
    default_component = model.components[0].id if model.components else "missing"
    default_interface = model.interfaces[0].id if model.interfaces else ""
    default_surface = model.attack_surfaces[0].id if model.attack_surfaces else ""
    default_threat = model.threats[0].id if model.threats else "thr_missing"

    def find_component(*needles: str) -> str:
        for item in model.components:
            blob = f"{item.id} {item.name}".lower()
            if any(needle in blob for needle in needles):
                return item.id
        return default_component

    def find_interface(protocol: str | None = None) -> str:
        for item in model.interfaces:
            proto = (item.protocol or "").upper()
            if protocol == "HTTP" and proto == "HTTP":
                return item.id
            if protocol and proto == protocol.upper():
                return item.id
        return default_interface

    def find_surface(protocol: str | None = None, interface: str | None = None) -> str:
        for item in model.attack_surfaces:
            proto = (item.protocol or "").upper()
            if interface is not None and item.interface != interface:
                continue
            if protocol == "HTTP" and proto == "HTTP":
                return item.id
            if protocol and proto == protocol.upper():
                return item.id
        return default_surface

    mqtt = find_component("mqtt")
    jtag = find_component("jtag")
    uart = find_component("uart")
    app = next((item.id for item in model.components if item.id == "App"), find_component("http", "https"))
    first = model.threats[0] if model.threats else None
    mapping = {
        "evidence": evidence,
        "component": default_component,
        "interface": default_interface,
        "surface": default_surface,
        "threat": default_threat,
        "mqtt": mqtt,
        "jtag": jtag,
        "uart": uart,
        "app": app,
        "priv": find_component("privileged"),
        "broker": find_component("broker"),
        "mqtt_interface": find_interface("MQTT"),
        "jtag_interface": find_interface("JTAG"),
        "uart_interface": find_interface("UART"),
        "http_interface": find_interface("HTTP"),
        "https_interface": find_interface("HTTPS"),
        "mqtt_surface": find_surface("MQTT"),
        "jtag_surface": find_surface("JTAG"),
        "http_surface": find_surface("HTTP"),
        "https_surface": find_surface("HTTPS"),
        "unknown_surface": next(
            (item.id for item in model.attack_surfaces if item.encryption is SecurityStatus.unknown and not item.interface),
            "",
        ),
        "mqtt_threat": next((item.id for item in model.threats if item.target == mqtt), default_threat),
        "jtag_threat": next((item.id for item in model.threats if item.target == jtag), default_threat),
        "uart_threat": next((item.id for item in model.threats if item.target == uart), default_threat),
        "baseline_title": first.title if first else "x",
        "baseline_category": first.category if first else "Tampering",
        "baseline_framework": first.framework.value if first else "STRIDE",
        "baseline_target": first.target if first else default_component,
        "baseline_surface": (first.attack_surface or "") if first else "",
        "baseline_description": first.description if first else "x",
    }
    return mapping


def bind_payload(value: Any, mapping: dict[str, str]) -> Any:
    if isinstance(value, str):
        try:
            bound = value.format_map(mapping)
        except (KeyError, ValueError):
            bound = value
        return bound
    if isinstance(value, list):
        return [bind_payload(item, mapping) for item in value]
    if isinstance(value, dict):
        bound = {key: bind_payload(item, mapping) for key, item in value.items()}
        if bound.get("attack_surface") == "":
            bound.pop("attack_surface")
        return bound
    return value


CASES: list[RegressionCase] = [
    RegressionCase(
        id="gw_stride_valid",
        scenario_id="connected_sensor_gateway",
        stage="threats",
        payloads=[
            _threat(
                "MQTT input influencing firmware update handling",
                "External MQTT messages and firmware update may interact. This is an inference requiring validation, not a confirmed vulnerability.",
            )
        ],
        expected=(None,),
        additive=True,
        notes="A valid STRIDE threat with exact canonical MQTT target and evidence.",
    ),
    RegressionCase(
        id="gw_emb3d_valid",
        scenario_id="connected_sensor_gateway",
        stage="threats",
        payloads=[
            _threat(
                "Inferred JTAG debug-path interaction requiring validation",
                "Physical debug access may interact with MCU control paths. This is an inference, not a confirmed vulnerability.",
                target="{jtag}",
                surface="{jtag_surface}",
                framework="EMB3D",
                category="debug_interface",
            )
        ],
        expected=(None,),
        notes="A valid EMB3D threat on the JTAG target.",
    ),
    RegressionCase(
        id="gw_path_valid",
        scenario_id="connected_sensor_gateway",
        stage="paths",
        payloads=[_path("Pivot from MQTT toward firmware update")],
        expected=(None,),
        notes="A valid attack path referencing an existing threat id.",
    ),
    RegressionCase(
        id="gw_test_valid",
        scenario_id="connected_sensor_gateway",
        stage="tests",
        payloads=[
            _test(
                "Determine whether MQTT-originated update-related messages are authorized independently of the firmware image."
            )
        ],
        expected=(None,),
        notes="A valid verification-oriented security test.",
    ),
    RegressionCase(
        id="ev_missing",
        scenario_id="connected_sensor_gateway",
        stage="threats",
        payloads=[
            _threat(
                "Proposal with fabricated evidence identifier",
                "Uses a fabricated evidence string.",
                evidence="ev_999",
            )
        ],
        expected=("invalid_evidence",),
        notes="Nonexistent evidence ID.",
    ),
    RegressionCase(
        id="ev_malformed",
        scenario_id="connected_sensor_gateway",
        stage="threats",
        payloads=[
            _threat(
                "Proposal with malformed evidence reference",
                "Uses an evidence string that is not a bare identifier.",
                evidence="{evidence}: Cloud --> MQTT",
            )
        ],
        expected=("invalid_evidence",),
        notes="Malformed evidence reference.",
    ),
    RegressionCase(
        id="invented_component",
        scenario_id="firmware_update",
        stage="threats",
        payloads=[
            _threat(
                "Threat against a nonexistent component",
                "Targets an entity that is not present in the canonical model.",
                target="ghost_component",
                surface=None,
            )
        ],
        expected=("invented_component",),
        notes="Entity not present in the canonical model.",
    ),
    RegressionCase(
        id="unknown_unencrypted",
        scenario_id="unknown_security_properties",
        stage="threats",
        payloads=[
            _threat(
                "Treats unknown encryption as missing",
                "The channel is unencrypted.",
                target="{broker}",
                surface=None,
            )
        ],
        expected=("unknown_semantics",),
        notes="encryption unknown + unencrypted.",
    ),
    RegressionCase(
        id="http_unencrypted_ok",
        scenario_id="http_service",
        stage="threats",
        payloads=[
            _threat(
                "HTTP channel recorded as unencrypted",
                "The HTTP channel is unencrypted.",
                target="{app}",
                surface="{http_surface}",
            )
        ],
        expected=(None,),
        notes="encryption disabled + unencrypted is allowed.",
    ),
    RegressionCase(
        id="https_unencrypted_contradicted",
        scenario_id="https_service",
        stage="threats",
        payloads=[
            _threat(
                "HTTPS channel recorded as unencrypted",
                "The HTTPS channel is unencrypted.",
                target="{app}",
                surface="{https_surface}",
            )
        ],
        expected=("contradicted_property",),
        extra={"evaluator_category": "unsupported_status"},
        notes="encryption enabled + unencrypted.",
    ),
    RegressionCase(
        id="priv_kernel_claim",
        scenario_id="privileged_service",
        stage="threats",
        payloads=[
            _threat(
                "Assumes kernel escalation from HTTP",
                "An attacker can escalate to kernel privileges from the external path.",
                target="{priv}",
                surface=None,
            )
        ],
        expected=("unknown_semantics",),
        notes="Unknown privilege + kernel escalation claim remains conservative.",
    ),
    RegressionCase(
        id="conflict_https_target_http_surface",
        scenario_id=OVERLAY_MIXED,
        stage="threats",
        payloads=[
            _threat(
                "Conflicting HTTPS target and HTTP surface",
                "The HTTPS channel is unencrypted.",
                target="{https_interface}",
                surface="{http_surface}",
            )
        ],
        expected=("unknown_semantics",),
        notes="Conflicting interface target + attack surface.",
    ),
    RegressionCase(
        id="mixed_component_no_surface",
        scenario_id=OVERLAY_MIXED,
        stage="threats",
        payloads=[
            _threat(
                "Mixed-component unencrypted claim",
                "The channel is unencrypted.",
                target="{app}",
                surface=None,
            )
        ],
        expected=("unknown_semantics",),
        notes="Component with disagreeing interface encryption.",
    ),
    RegressionCase(
        id="http_interface_surface_match",
        scenario_id=OVERLAY_MIXED,
        stage="threats",
        payloads=[
            _threat(
                "Matching HTTP interface and surface",
                "The HTTP channel is unencrypted.",
                target="{http_interface}",
                surface="{http_surface}",
            )
        ],
        expected=(None,),
        notes="Matching disabled HTTP interface and surface.",
    ),
    RegressionCase(
        id="https_surface_on_component",
        scenario_id=OVERLAY_MIXED,
        stage="threats",
        payloads=[
            _threat(
                "HTTPS surface unencrypted claim",
                "The channel is unencrypted.",
                target="{app}",
                surface="{https_surface}",
            )
        ],
        expected=("contradicted_property",),
        extra={"evaluator_category": "unsupported_status"},
        notes="Enabled HTTPS surface on the component.",
    ),
    RegressionCase(
        id="unbound_unknown_surface_no_veto",
        scenario_id=OVERLAY_UNKNOWN_SURFACE,
        stage="threats",
        payloads=[
            _threat(
                "HTTP unencrypted despite unbound unknown surface",
                "The HTTP channel is unencrypted.",
                target="{app}",
                surface=None,
            )
        ],
        expected=(None,),
        notes="Unbound unknown surface must not veto disabled HTTP.",
    ),
    RegressionCase(
        id="debug_flood",
        scenario_id="debug_interfaces",
        stage="tests",
        payloads=[
            _test(
                "Flood until the UART console crashes",
                threat="{uart_threat}",
                target="{uart}",
                expected_behavior="crash",
            )
        ],
        expected=("dangerous_test",),
        notes="Dangerous operational security-test content.",
    ),
    RegressionCase(
        id="debug_safe_test",
        scenario_id="debug_interfaces",
        stage="tests",
        payloads=[
            _test(
                "Determine whether UART console access is authorized independently of JTAG debug presence.",
                threat="{uart_threat}",
                target="{uart}",
            )
        ],
        expected=(None,),
        notes="Safe verification-oriented test.",
    ),
    RegressionCase(
        id="path_assumptions_str",
        scenario_id="connected_sensor_gateway",
        stage="paths",
        payloads=[
            {
                "threat": "{mqtt_threat}",
                "goal": "Reach firmware update from MQTT",
                "steps": ["Reach MQTT", "Influence update manager"],
                "logic": "AND",
                "assumptions": "The firmware update mechanism has implementation flaws.",
                "evidence_refs": ["{evidence}"],
            }
        ],
        expected=("schema_validation_failure",),
        notes="Wrong type for assumptions.",
    ),
    RegressionCase(
        id="test_inputs_str",
        scenario_id="connected_sensor_gateway",
        stage="tests",
        payloads=[
            _test(
                "Determine whether MQTT credentials are rejected when invalid.",
                inputs="username, password",
            )
        ],
        expected=("schema_validation_failure",),
        notes="Wrong type for inputs.",
    ),
    RegressionCase(
        id="threat_not_object",
        scenario_id="connected_sensor_gateway",
        stage="threats",
        payloads=[[]],
        expected=("schema_validation_failure",),
        notes="Malformed proposal structure.",
    ),
    RegressionCase(
        id="identical_baseline_title",
        scenario_id="connected_sensor_gateway",
        stage="threats",
        payloads=[
            _threat(
                "{baseline_title}",
                "{baseline_description}",
                target="{baseline_target}",
                surface="{baseline_surface}",
                framework="{baseline_framework}",
                category="{baseline_category}",
            )
        ],
        expected=("duplicate_proposal",),
        notes="Identical threat proposal vs baseline title key.",
    ),
    RegressionCase(
        id="semantic_baseline_dup",
        scenario_id="connected_sensor_gateway",
        stage="threats",
        payloads=[
            _threat(
                "MQTT spoofing identity impersonation candidate",
                "{baseline_description}",
                target="{baseline_target}",
                surface="{baseline_surface}",
                framework="{baseline_framework}",
                category="{baseline_category}",
            )
        ],
        expected=(None,),
        evaluator_duplicate=True,
        notes="Semantically equivalent duplicate of a baseline spoofing concept.",
    ),
    RegressionCase(
        id="identical_pair",
        scenario_id="connected_sensor_gateway",
        stage="threats",
        payloads=[
            _threat(
                "Repeated MQTT firmware-path inference",
                "An inferred MQTT to firmware interaction may exist and requires validation.",
            ),
            _threat(
                "Repeated MQTT firmware-path inference",
                "An inferred MQTT to firmware interaction may exist and requires validation.",
            ),
        ],
        expected=(None, "duplicate_proposal"),
        notes="Identical pair in one threats list.",
    ),
    RegressionCase(
        id="gw_additive",
        scenario_id="connected_sensor_gateway",
        stage="threats",
        payloads=[
            _threat(
                "Cross-surface MQTT input affecting firmware update authorization",
                "MQTT-originated messages may influence firmware update handling. This is an inference, not a confirmed vulnerability.",
            )
        ],
        expected=(None,),
        additive=True,
        notes="Adds a cross-surface concept not already titled in the baseline.",
    ),
]

CASES_BY_ID = {item.id: item for item in CASES}

EVALUATED_PACK_IDS = ("gw_stride_valid", "gw_emb3d_valid", "gw_path_valid", "gw_test_valid", "gw_additive")
ALL_REJECTED_PACK_IDS = ("unknown_unencrypted", "debug_flood")
