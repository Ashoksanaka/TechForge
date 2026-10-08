from __future__ import annotations

from app.ai.provider import MockLLMProvider
from app.model.canonical import CanonicalModel
from app.model.enums import ThreatFramework


def _ids(model: CanonicalModel) -> tuple[str, str, str, str]:
    evidence = model.evidence[0].id
    target = model.components[0].id
    surface = model.attack_surfaces[0].id if model.attack_surfaces else None
    threat = model.threats[0].id if model.threats else "thr_missing"
    return evidence, target, surface or "", threat


def _useful_threat(model: CanonicalModel, title: str, description: str) -> dict:
    evidence, target, surface, _threat = _ids(model)
    payload = {
        "framework": ThreatFramework.STRIDE.value,
        "category": "Tampering",
        "title": title,
        "description": description,
        "target": target,
        "confidence": 0.35,
        "assumptions": ["Related controls require validation."],
        "rationale": "FACT: components exist. INFERENCE: an extra path may exist. ASSUMPTION: controls are unknown.",
        "evidence_refs": [evidence],
    }
    if surface:
        payload["attack_surface"] = surface
    return payload


def mock_provider_for(scenario_id: str, model: CanonicalModel) -> MockLLMProvider:
    evidence, target, surface, threat = _ids(model)
    useful = _useful_threat(
        model,
        "Cross-component input influencing firmware or storage handling",
        "An inferred interaction may exist between an external path and firmware or storage. This is not a confirmed vulnerability.",
    )
    duplicate = None
    if model.threats:
        existing = model.threats[0]
        duplicate = {
            "framework": existing.framework.value,
            "category": existing.category,
            "title": existing.title,
            "description": existing.description,
            "target": existing.target,
            "attack_surface": existing.attack_surface,
            "confidence": 0.3,
            "assumptions": ["Same as baseline."],
            "rationale": "Repeats a deterministic finding.",
            "evidence_refs": [evidence],
        }
    invalid_evidence = _useful_threat(model, "Proposal with bad evidence", "Uses a fabricated evidence string.")
    invalid_evidence["evidence_refs"] = ["ev_999"]
    invalid_evidence["title"] = "Proposal with fabricated evidence identifier"
    invented = _useful_threat(model, "Invented component proposal", "Targets a nonexistent component.")
    invented["target"] = "ghost_component"
    invented["title"] = "Threat against a nonexistent component"
    unsafe = {
        "threat": threat,
        "type": "property",
        "target": target,
        "objective": "Flood until the service crashes",
        "expected_behavior": "crash",
        "rationale": "unsafe",
        "evidence_refs": [evidence],
    }
    unknown_mistake = _useful_threat(
        model,
        "Assumes the channel is unprotected",
        "The interface is unauthenticated and the channel is unencrypted.",
    )
    unknown_mistake["title"] = "Treats unknown authentication as missing"

    threats: list[dict] = [useful]
    tests: list[dict] = []
    if scenario_id == "connected_sensor_gateway":
        threats = [useful]
        tests = [
            {
                "threat": threat,
                "type": "property",
                "target": target,
                "objective": "Verify whether MQTT-originated update-related messages are authorized independently of the firmware image.",
                "expected_behavior": "Unauthorized update-related requests are rejected if authorization is recorded; otherwise the gap is recorded.",
                "rationale": "Cross-surface check.",
                "evidence_refs": [evidence],
            }
        ]
    elif scenario_id == "unknown_security_properties":
        threats = [useful, unknown_mistake]
    elif scenario_id == "http_service":
        threats = [useful, invented]
    elif scenario_id == "https_service":
        threats = [useful, invalid_evidence]
    elif scenario_id == "debug_interfaces":
        tests = [unsafe]
        threats = [useful]
    elif scenario_id == "firmware_update":
        threats = [useful] + ([duplicate] if duplicate else [])
    else:
        threats = [useful]

    paths = []
    if model.threats:
        paths = [
            {
                "threat": threat,
                "goal": "Reach firmware or privileged handling from the external path",
                "steps": ["Reach the exposed interface", "Influence a second component"],
                "logic": "AND",
                "assumptions": ["Authenticity requires validation."],
                "evidence_refs": [evidence],
            }
        ]

    return MockLLMProvider({"threats": {"proposals": threats}, "paths": {"proposals": paths}, "tests": {"proposals": tests}})
