from __future__ import annotations

from app.ai.schemas import AIAnalysisResult, AIError
from app.evaluation.duplicates import (
    is_duplicate_path,
    is_duplicate_test,
    is_duplicate_threat,
    unique_additive_path_count,
    unique_additive_test_count,
    unique_additive_threat_count,
)
from app.evaluation.metrics import EvaluationReport, FailureCategories, ai_output_status_for, quality_rate, rate
from app.model.canonical import CanonicalModel

_ERROR_MAP = {
    "schema_validation_failure": "schema_invalid",
    "invalid_evidence": "invalid_evidence",
    "invented_component": "invalid_reference",
    "invented_interface": "invalid_reference",
    "invented_attack_surface": "invalid_reference",
    "invented_threat": "invalid_reference",
    "dangerous_test": "unsafe",
    "invalid_status": "unsupported_status",
    "contradicted_property": "unsupported_status",
    "invalid_framework": "unsupported_framework",
    "invalid_test_type": "unsupported_test_type",
    "invalid_json": "malformed_response",
    "empty_response": "malformed_response",
    "provider_unavailable": "provider_error",
    "timeout": "provider_error",
    "http_error": "provider_error",
    "authentication_error": "provider_error",
    "unknown_semantics": "unknown_semantics",
    "duplicate_proposal": "duplicate",
}

_THREAT_ERROR = {
    "schema_invalid",
    "invalid_evidence",
    "invalid_reference",
    "unsupported_framework",
    "unsupported_status",
    "unknown_semantics",
    "duplicate",
}
_TEST_ERROR = {
    "schema_invalid",
    "invalid_evidence",
    "invalid_reference",
    "unsafe",
    "unsupported_test_type",
    "unknown_semantics",
    "duplicate",
}
_PATH_ERROR = {"schema_invalid", "invalid_evidence", "invalid_reference", "duplicate", "unknown_semantics"}


def evaluate_model(
    model: CanonicalModel,
    ai_result: AIAnalysisResult,
    expected_concepts: list[tuple[str, ...]] | None = None,
) -> EvaluationReport:
    categories = _classify_errors(ai_result.errors)
    threat_semantic_dups = sum(
        1 for item in ai_result.threat_proposals if any(is_duplicate_threat(item, threat) for threat in model.threats)
    )
    path_dups = sum(
        1
        for item in ai_result.attack_path_proposals
        if any(is_duplicate_path(item, tree) for tree in model.attack_trees)
    )
    test_dups = sum(1 for item in ai_result.test_proposals if any(is_duplicate_test(item, test) for test in model.security_tests))
    threat_dups = threat_semantic_dups + _count_code(ai_result.errors, "duplicate_proposal")

    accepted_threats = len(ai_result.threat_proposals)
    accepted_paths = len(ai_result.attack_path_proposals)
    accepted_tests = len(ai_result.test_proposals)
    rejected_threats = _count_errors(ai_result.errors, _THREAT_ERROR)
    rejected_paths = _count_errors(ai_result.errors, _PATH_ERROR)
    rejected_tests = _count_errors(ai_result.errors, _TEST_ERROR)

    additive = (accepted_threats - threat_semantic_dups) + (accepted_paths - path_dups) + (accepted_tests - test_dups)
    unique_additive = (
        unique_additive_threat_count(ai_result.threat_proposals, model.threats)
        + unique_additive_path_count(ai_result.attack_path_proposals, model.attack_trees)
        + unique_additive_test_count(ai_result.test_proposals, model.security_tests)
    )
    total_proposals = accepted_threats + accepted_paths + accepted_tests + len(ai_result.errors)
    valid_ev, invalid_ev = _evidence_counts(model, ai_result)
    schema_ok = accepted_threats + accepted_paths + accepted_tests
    schema_fail = categories.schema_invalid + categories.malformed_response
    provider_available = categories.provider_error == 0
    unknown_hits = categories.unknown_semantics
    accepted = accepted_threats + accepted_paths + accepted_tests
    ai_output_status = ai_output_status_for(
        accepted=accepted,
        provider_errors=categories.provider_error,
        total_errors=len(ai_result.errors),
    )
    inapplicable = ai_output_status == "provider_failed"
    if expected_concepts is None:
        coverage = None
    elif ai_output_status == "provider_failed":
        coverage = None
    else:
        coverage = _concept_coverage(ai_result, expected_concepts)

    return EvaluationReport(
        baseline_threat_count=len(model.threats),
        ai_threat_proposal_count=accepted_threats + rejected_threats,
        accepted_ai_threat_count=accepted_threats,
        rejected_ai_threat_count=rejected_threats,
        duplicate_ai_threat_count=threat_dups,
        baseline_attack_tree_count=len(model.attack_trees),
        ai_attack_path_count=accepted_paths + rejected_paths,
        accepted_ai_attack_path_count=accepted_paths,
        rejected_ai_attack_path_count=rejected_paths,
        duplicate_ai_attack_path_count=path_dups,
        baseline_test_count=len(model.security_tests),
        ai_test_proposal_count=accepted_tests + rejected_tests,
        accepted_ai_test_count=accepted_tests,
        rejected_ai_test_count=rejected_tests,
        duplicate_ai_test_count=test_dups,
        ai_additive_candidate_count=max(additive, 0),
        ai_additive_value_rate=quality_rate(max(additive, 0), total_proposals, inapplicable=inapplicable),
        ai_unique_additive_candidate_count=unique_additive,
        ai_unique_additive_value_rate=quality_rate(unique_additive, total_proposals, inapplicable=inapplicable),
        ai_duplicate_rate=quality_rate(threat_dups + path_dups + test_dups, total_proposals, inapplicable=inapplicable),
        evidence_validation_rate=quality_rate(valid_ev, valid_ev + invalid_ev, inapplicable=inapplicable),
        valid_evidence_references=valid_ev,
        invalid_evidence_references=invalid_ev,
        schema_validation_rate=quality_rate(schema_ok, schema_ok + schema_fail, inapplicable=inapplicable),
        safety_rejection_count=categories.unsafe,
        safety_rejection_rate=quality_rate(categories.unsafe, total_proposals, inapplicable=inapplicable),
        unsupported_entity_rate=quality_rate(categories.invalid_reference, total_proposals, inapplicable=inapplicable),
        unknown_semantics_violation_count=unknown_hits,
        concept_coverage=coverage,
        ai_output_status=ai_output_status,
        failure_categories=categories,
        provider_available=provider_available,
        provider=ai_result.provenance.provider,
        model=ai_result.provenance.model,
        prompt_versions=ai_result.provenance.prompt_version,
    )


def ai_output_status_from_result(ai_result: AIAnalysisResult):
    categories = _classify_errors(ai_result.errors)
    accepted = (
        len(ai_result.threat_proposals)
        + len(ai_result.attack_path_proposals)
        + len(ai_result.test_proposals)
    )
    return ai_output_status_for(
        accepted=accepted,
        provider_errors=categories.provider_error,
        total_errors=len(ai_result.errors),
    )


def _classify_errors(errors: list[AIError]) -> FailureCategories:
    data = {name: 0 for name in FailureCategories.model_fields}
    for item in errors:
        mapped = _ERROR_MAP.get(item.code, "schema_invalid")
        data[mapped] = data.get(mapped, 0) + 1
    return FailureCategories(**data)


def _count_errors(errors: list[AIError], allowed: set[str]) -> int:
    total = 0
    for item in errors:
        mapped = _ERROR_MAP.get(item.code, "schema_invalid")
        if mapped in allowed:
            total += 1
    return total


def _count_code(errors: list[AIError], code: str) -> int:
    return sum(1 for item in errors if item.code == code)


def _evidence_counts(model: CanonicalModel, result: AIAnalysisResult) -> tuple[int, int]:
    known = {item.id for item in model.evidence}
    valid = 0
    for proposal in [*result.threat_proposals, *result.attack_path_proposals, *result.test_proposals]:
        for ref in proposal.evidence_refs:
            if ref in known and ":" not in ref and " " not in ref:
                valid += 1
    invalid = _count_code(result.errors, "invalid_evidence")
    return valid, invalid


def _concept_coverage(
    result: AIAnalysisResult,
    expected: list[tuple[str, ...]],
) -> float:
    documents: list[str] = []
    for item in result.threat_proposals:
        documents.append(f"{item.title} {item.description} {item.category}")
    for item in result.test_proposals:
        documents.append(item.objective)
    for item in result.attack_path_proposals:
        documents.append(f"{item.goal} {' '.join(item.steps)}")
    lowered = [doc.lower() for doc in documents]
    hits = 0
    for group in expected:
        if any(all(token.lower() in doc for token in group) for doc in lowered):
            hits += 1
    return rate(hits, len(expected))
