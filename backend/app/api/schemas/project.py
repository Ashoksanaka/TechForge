from typing import Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.api.schemas.drift import DriftFindingView
from app.extraction.configuration import ConfigurationArtifact
from app.evaluation.metrics import AiOutputStatus
from app.model.canonical import CanonicalModel, System
from app.model.entities import AttackSurface
from app.model.project import ProjectAIProposals, TropicKnowledgeView
from app.ai.schemas import AIRejectedProposal
from app.model.threats import AttackTree, SecurityTest, TestResult, Threat

_MAX_ARCHITECTURE = 200_000

ObservedSourceType = Literal["configuration", "source_code"]


class ProjectAnalyzeRequest(BaseModel):
    """Architecture analysis with optional observed artifact for drift comparison.

    Supply at most one of observed_mermaid_text or observed_configuration.
    Neither means drift is not requested. Configuration requires
    observed_source_type=configuration.
    """

    model_config = ConfigDict(extra="forbid")

    intended_text: str = Field(min_length=1, max_length=_MAX_ARCHITECTURE)
    intended_artifact_name: str = "architecture.mmd"
    observed_mermaid_text: str | None = Field(default=None, max_length=_MAX_ARCHITECTURE)
    observed_configuration: ConfigurationArtifact | None = None
    observed_source_type: ObservedSourceType | None = None
    observed_artifact_name: str = "observed.mmd"
    run_ai: bool = False
    use_tropic_knowledge: bool = False

    @model_validator(mode="after")
    def validate_observed_selection(self) -> Self:
        if self.observed_mermaid_text is not None and self.observed_configuration is not None:
            raise ValueError("Supply either observed Mermaid or observed configuration, not both.")
        if self.observed_configuration is not None and self.observed_source_type != "configuration":
            raise ValueError(
                "observed_source_type must be configuration when observed configuration is supplied."
            )
        return self


class DeterministicAnalysisView(BaseModel):
    """Same deterministic collections as AnalyzeResponse, without AI fields."""

    model_config = ConfigDict(extra="forbid")

    system: System
    canonical_model: CanonicalModel
    attack_surfaces: list[AttackSurface]
    threats: list[Threat]
    attack_trees: list[AttackTree]
    security_tests: list[SecurityTest]
    test_results: list[TestResult]


class ProjectAnalyzeResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    analysis: DeterministicAnalysisView
    drift_enabled: bool
    drift_finding_count: int
    drift_findings: list[DriftFindingView]
    ai_enabled: bool = False
    ai_output_status: AiOutputStatus | None = None
    ai_proposals: ProjectAIProposals | None = None
    ai_rejected_proposals: list[AIRejectedProposal] = Field(default_factory=list)
    tropic_knowledge: TropicKnowledgeView = Field(default_factory=TropicKnowledgeView)
