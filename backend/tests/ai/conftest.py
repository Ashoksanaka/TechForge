from app.model.canonical import CanonicalModel, System
from app.model.entities import AttackSurface, Component, Interface
from app.model.enums import (
    ComponentType,
    Criticality,
    ExposureLevel,
    ExtractionMethod,
    InterfaceType,
    PrivilegeLevel,
    SecurityStatus,
    SourceType,
    ThreatFramework,
    ThreatStatus,
    TrustLevel,
)
from app.model.evidence import Evidence, EvidenceLocation
from app.model.threats import Threat


def sample_model(**kwargs) -> CanonicalModel:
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
        components=[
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
        interfaces=[
            Interface(
                id="if1",
                name="MQTT",
                type=InterfaceType.network,
                protocol="MQTT",
                encrypted=SecurityStatus.unknown,
                authenticated=SecurityStatus.unknown,
                exposure=ExposureLevel.external,
                component="MQTT",
                evidence=["e1"],
            )
        ],
        attack_surfaces=[
            AttackSurface(
                id="as1",
                name="MQTT",
                category=InterfaceType.network,
                interface="if1",
                component="MQTT",
                exposure=ExposureLevel.external,
                protocol="MQTT",
                authentication=SecurityStatus.unknown,
                encryption=SecurityStatus.unknown,
                input=True,
                output=False,
                evidence=["e1"],
                confidence=0.7,
            )
        ],
        threats=[
            Threat(
                id="thr1",
                framework=ThreatFramework.STRIDE,
                category="Spoofing",
                title="Existing MQTT spoofing",
                description="deterministic",
                target="MQTT",
                attack_surface="as1",
                severity=Criticality.unknown,
                confidence=0.6,
                status=ThreatStatus.candidate,
                evidence=["e1"],
            )
        ],
        **kwargs,
    )


def valid_threat_payload(**overrides) -> dict:
    data = {
        "framework": "STRIDE",
        "category": "Tampering",
        "title": "MQTT to firmware-update interaction",
        "description": "An inferred path may let MQTT input influence firmware update handling. This is an inference, not a confirmed vulnerability.",
        "target": "MQTT",
        "attack_surface": "as1",
        "confidence": 0.4,
        "assumptions": ["Firmware update authentication posture requires validation."],
        "rationale": "FACT: MQTT and update components exist. INFERENCE: they may interact. ASSUMPTION: update authenticity is unknown.",
        "evidence_refs": ["e1"],
    }
    data.update(overrides)
    return data
