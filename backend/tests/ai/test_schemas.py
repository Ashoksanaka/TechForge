from app.ai.schemas import AITestProposal, AIThreatProposal
from app.model.enums import TestType, ThreatFramework
from pydantic import ValidationError
import pytest


def test_threat_schema_accepts_valid_payload() -> None:
    proposal = AIThreatProposal.model_validate(
        {
            "framework": "STRIDE",
            "category": "Tampering",
            "title": "t",
            "description": "d",
            "target": "MQTT",
            "confidence": 0.5,
            "rationale": "r",
            "evidence_refs": ["e1"],
        }
    )
    assert proposal.framework is ThreatFramework.STRIDE
    assert "status" not in proposal.model_dump()


def test_extra_fields_and_confidence_rejected() -> None:
    with pytest.raises(ValidationError):
        AIThreatProposal.model_validate(
            {
                "framework": "STRIDE",
                "category": "Tampering",
                "title": "t",
                "description": "d",
                "target": "MQTT",
                "confidence": 0.5,
                "rationale": "r",
                "status": "confirmed",
            }
        )
    with pytest.raises(ValidationError):
        AIThreatProposal.model_validate(
            {
                "framework": "STRIDE",
                "category": "Tampering",
                "title": "t",
                "description": "d",
                "target": "MQTT",
                "confidence": 1.5,
                "rationale": "r",
            }
        )


def test_test_schema_types() -> None:
    proposal = AITestProposal.model_validate(
        {
            "threat": "thr1",
            "type": "property",
            "target": "MQTT",
            "objective": "Verify whether authentication is required.",
            "expected_behavior": "Requirement is recorded.",
            "rationale": "Unknown auth needs validation.",
            "evidence_refs": ["e1"],
        }
    )
    assert proposal.type is TestType.property
