from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

AiOutputStatus = Literal["provider_failed", "empty_proposals", "all_rejected", "evaluated"]


class FailureCategories(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_invalid: int = 0
    invalid_evidence: int = 0
    invalid_reference: int = 0
    unsafe: int = 0
    unsupported_status: int = 0
    unsupported_framework: int = 0
    unsupported_test_type: int = 0
    malformed_response: int = 0
    provider_error: int = 0
    unknown_semantics: int = 0
    duplicate: int = 0


class EvaluationReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    baseline_threat_count: int
    ai_threat_proposal_count: int
    accepted_ai_threat_count: int
    rejected_ai_threat_count: int
    duplicate_ai_threat_count: int

    baseline_attack_tree_count: int
    ai_attack_path_count: int
    accepted_ai_attack_path_count: int
    rejected_ai_attack_path_count: int
    duplicate_ai_attack_path_count: int

    baseline_test_count: int
    ai_test_proposal_count: int
    accepted_ai_test_count: int
    rejected_ai_test_count: int
    duplicate_ai_test_count: int

    ai_additive_candidate_count: int
    ai_additive_value_rate: float | None
    ai_unique_additive_candidate_count: int = 0
    ai_unique_additive_value_rate: float | None = None
    ai_duplicate_rate: float | None

    evidence_validation_rate: float | None
    valid_evidence_references: int
    invalid_evidence_references: int
    schema_validation_rate: float | None
    safety_rejection_count: int
    safety_rejection_rate: float | None
    unsupported_entity_rate: float | None
    unknown_semantics_violation_count: int
    concept_coverage: float | None = None
    ai_output_status: AiOutputStatus = "evaluated"

    failure_categories: FailureCategories = Field(default_factory=FailureCategories)
    provider_available: bool
    provider: str
    model: str
    prompt_versions: str


def rate(numerator: int, denominator: int) -> float:
    if denominator <= 0:
        return 0.0
    return numerator / denominator


def quality_rate(numerator: int, denominator: int, *, inapplicable: bool = False) -> float | None:
    if inapplicable or denominator <= 0:
        return None
    return numerator / denominator


def ai_output_status_for(*, accepted: int, provider_errors: int, total_errors: int) -> AiOutputStatus:
    validation_errors = total_errors - provider_errors
    if accepted > 0:
        return "evaluated"
    if provider_errors > 0 and validation_errors == 0:
        return "provider_failed"
    if validation_errors > 0:
        return "all_rejected"
    return "empty_proposals"
