"""Drift findings are evidence-backed mismatches between known intended and known
observed facts. The explanation describes the factual disagreement; it does not
establish exploitability or vulnerability.
"""

from __future__ import annotations

from enum import Enum

from pydantic import BaseModel, ConfigDict, Field

from app.model.enums import Criticality


class DriftStatus(str, Enum):
    candidate = "candidate"
    needs_review = "needs_review"


class DriftFinding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1)
    entity_id: str = Field(min_length=1)
    property_name: str = Field(min_length=1)
    expected: str = Field(min_length=1)
    observed: str = Field(min_length=1)
    architecture_evidence_id: str = Field(min_length=1)
    implementation_evidence_id: str = Field(min_length=1)
    severity: Criticality = Criticality.unknown
    confidence: float = Field(ge=0.0, le=1.0)
    assumptions: list[str] = Field(default_factory=list)
    status: DriftStatus = DriftStatus.candidate
    reason: str = Field(min_length=1)
    architecture_entity_id: str | None = None
    implementation_entity_id: str | None = None
    identity_binding_id: str | None = None
    identity_binding_evidence_ids: list[str] = Field(default_factory=list)
