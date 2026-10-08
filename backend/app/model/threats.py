from pydantic import BaseModel, Field

from app.model.enums import (
    AttackNodeType,
    Criticality,
    LogicType,
    TestStatus,
    TestType,
    ThreatFramework,
    ThreatStatus,
)


class Threat(BaseModel):
    id: str = Field(min_length=1)
    framework: ThreatFramework
    category: str
    title: str
    description: str
    target: str
    attack_surface: str | None = None
    severity: Criticality
    confidence: float = Field(ge=0.0, le=1.0)
    status: ThreatStatus
    evidence: list[str] = Field(default_factory=list)
    mitigations: list[str] = Field(default_factory=list)
    assumptions: list[str] = Field(default_factory=list)


class AttackTreeNode(BaseModel):
    id: str = Field(min_length=1)
    type: AttackNodeType
    text: str
    logic: LogicType | None = None
    children: list[str] = Field(default_factory=list)
    evidence: list[str] = Field(default_factory=list)
    confidence: float = Field(ge=0.0, le=1.0)


class AttackTree(BaseModel):
    id: str = Field(min_length=1)
    root_goal: str
    threat: str
    nodes: list[AttackTreeNode] = Field(default_factory=list)
    feasibility_score: float = Field(ge=0.0, le=1.0)
    confidence: float = Field(ge=0.0, le=1.0)


class SecurityTest(BaseModel):
    __test__ = False

    id: str = Field(min_length=1)
    threat: str
    attack_path: str | None = None
    type: TestType
    target: str
    objective: str
    inputs: list[str] = Field(default_factory=list)
    expected_behavior: str
    status: TestStatus
    evidence: list[str] = Field(default_factory=list)


class TestResult(BaseModel):
    __test__ = False

    id: str = Field(min_length=1)
    test: str
    status: TestStatus
    observations: list[str] = Field(default_factory=list)
    artifacts: list[str] = Field(default_factory=list)
    coverage: float | None = Field(default=None, ge=0.0, le=1.0)
    evidence: list[str] = Field(default_factory=list)
