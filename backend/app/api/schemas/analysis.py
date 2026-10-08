from pydantic import BaseModel, ConfigDict, Field

from app.ai.schemas import AIAnalysisResult
from app.evaluation.metrics import EvaluationReport
from app.model.canonical import CanonicalModel, System
from app.model.entities import AttackSurface
from app.model.threats import AttackTree, SecurityTest, TestResult, Threat

_MAX_ARCHITECTURE = 200_000


class AnalyzeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    architecture: str = Field(min_length=1, max_length=_MAX_ARCHITECTURE)
    artifact_name: str = "architecture.mmd"
    run_ai: bool = False
    run_evaluation: bool = False
    run_validation: bool = False


class ErrorBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    code: str
    message: str


class ErrorResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    error: ErrorBody


class AnalyzeResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    system: System
    canonical_model: CanonicalModel
    attack_surfaces: list[AttackSurface]
    threats: list[Threat]
    attack_trees: list[AttackTree]
    security_tests: list[SecurityTest]
    test_results: list[TestResult]
    ai_analysis: AIAnalysisResult | None = None
    evaluation: EvaluationReport | None = None
