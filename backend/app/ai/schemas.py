from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from app.model.enums import LogicType, TestType, ThreatFramework


class AIThreatProposal(BaseModel):
    model_config = ConfigDict(extra="forbid")

    framework: ThreatFramework
    category: str = Field(min_length=1)
    title: str = Field(min_length=1)
    description: str = Field(min_length=1)
    target: str = Field(min_length=1)
    attack_surface: str | None = None
    confidence: float = Field(ge=0.0, le=1.0)
    assumptions: list[str] = Field(default_factory=list)
    rationale: str = Field(min_length=1)
    evidence_refs: list[str] = Field(default_factory=list)
    knowledge_refs: list[str] = Field(default_factory=list)


class AITestProposal(BaseModel):
    model_config = ConfigDict(extra="forbid")

    threat: str = Field(min_length=1)
    type: TestType
    target: str = Field(min_length=1)
    objective: str = Field(min_length=1)
    inputs: list[str] = Field(default_factory=list)
    expected_behavior: str = Field(min_length=1)
    rationale: str = Field(min_length=1)
    evidence_refs: list[str] = Field(default_factory=list)
    knowledge_refs: list[str] = Field(default_factory=list)


class AIAttackPathProposal(BaseModel):
    model_config = ConfigDict(extra="forbid")

    threat: str = Field(min_length=1)
    goal: str = Field(min_length=1)
    steps: list[str] = Field(min_length=1)
    logic: LogicType
    assumptions: list[str] = Field(default_factory=list)
    evidence_refs: list[str] = Field(default_factory=list)
    knowledge_refs: list[str] = Field(default_factory=list)


class AIProvenance(BaseModel):
    model_config = ConfigDict(extra="forbid")

    provider: str
    model: str
    prompt_version: str
    reasoning_effort: str
    timestamp: datetime
    source_model_version: str | None = None


class AIError(BaseModel):
    model_config = ConfigDict(extra="forbid")

    code: str
    message: str


class AIRejectedProposal(BaseModel):
    model_config = ConfigDict(extra="forbid")

    stage: Literal["threat", "attack_path", "security_test"]
    index: int | None = None
    error_code: str
    error_message: str
    proposal: dict[str, Any] | None = None
    parse_failure: bool = False
    scenario_id: str | None = None
    provider: str | None = None
    model: str | None = None


class AIProposalBatch(BaseModel):
    model_config = ConfigDict(extra="forbid")

    proposals: list[dict] = Field(default_factory=list)


class AIAnalysisResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    threat_proposals: list[AIThreatProposal] = Field(default_factory=list)
    attack_path_proposals: list[AIAttackPathProposal] = Field(default_factory=list)
    test_proposals: list[AITestProposal] = Field(default_factory=list)
    provenance: AIProvenance
    errors: list[AIError] = Field(default_factory=list)
    rejected_proposals: list[AIRejectedProposal] = Field(default_factory=list)


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


TaskKind = Literal["threats", "paths", "tests"]
