"""Orchestration-level analysis result.

CanonicalModel: facts extracted from one artifact/system representation.
DriftFinding: a mismatch between known intended and known observed facts.
ProjectAnalysisResult: an orchestration-level result combining the primary
architecture analysis with optional drift findings and optional AI proposals.

A DriftFinding is not a vulnerability. CanonicalModel describes one system
representation. Drift detection compares two CanonicalModels.
AI proposals are an augmentation layer and are never merged into CanonicalModel.
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.ai.schemas import AIAttackPathProposal, AIRejectedProposal, AITestProposal, AIThreatProposal
from app.evaluation.metrics import AiOutputStatus
from app.model.canonical import CanonicalModel
from app.model.drift import DriftFinding


class TropicKnowledgeView(BaseModel):
    """Audit counts for optional TROPIC AI context. Not architecture evidence."""

    model_config = ConfigDict(extra="forbid")

    tropic_knowledge_enabled: bool = False
    candidate_count: int = 0
    applicable_count: int = 0
    direct_count: int = 0
    conditional_count: int = 0
    excluded_not_relevant_count: int = 0
    unresolved_count: int = 0
    context_record_ids: list[str] = Field(default_factory=list)


class ProjectAIProposals(BaseModel):
    model_config = ConfigDict(extra="forbid")

    threat_proposals: list[AIThreatProposal] = Field(default_factory=list)
    attack_path_proposals: list[AIAttackPathProposal] = Field(default_factory=list)
    test_proposals: list[AITestProposal] = Field(default_factory=list)


class ProjectAnalysisResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    analysis: CanonicalModel
    drift_findings: list[DriftFinding] = Field(default_factory=list)
    drift_enabled: bool = False
    ai_enabled: bool = False
    ai_output_status: AiOutputStatus | None = None
    ai_proposals: ProjectAIProposals | None = None
    ai_rejected_proposals: list[AIRejectedProposal] = Field(default_factory=list)
    tropic_knowledge: TropicKnowledgeView = Field(default_factory=TropicKnowledgeView)

    @property
    def drift_finding_count(self) -> int:
        return len(self.drift_findings)

    @model_validator(mode="after")
    def _snapshot_inputs(self) -> ProjectAnalysisResult:
        self.analysis = self.analysis.model_copy(deep=True)
        self.drift_findings = [item.model_copy(deep=True) for item in self.drift_findings]
        if self.ai_proposals is not None:
            self.ai_proposals = self.ai_proposals.model_copy(deep=True)
        self.ai_rejected_proposals = [item.model_copy(deep=True) for item in self.ai_rejected_proposals]
        self.tropic_knowledge = self.tropic_knowledge.model_copy(deep=True)
        return self
