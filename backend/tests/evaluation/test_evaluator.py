import json

from app.ai.schemas import AIAnalysisResult, AIError, AITestProposal, AIThreatProposal, utc_now
from app.ai.schemas import AIProvenance
from app.evaluation.duplicates import is_duplicate_test
from app.evaluation.evaluator import evaluate_model
from app.evaluation.metrics import EvaluationReport
from app.model.enums import TestStatus, TestType, ThreatFramework
from app.model.threats import SecurityTest
from tests.ai.conftest import sample_model
from tests.evaluation.historical_artifacts import historical_gemini_eval_path

_QUALITY_RATES = (
    "schema_validation_rate",
    "evidence_validation_rate",
    "ai_additive_value_rate",
    "ai_unique_additive_value_rate",
    "ai_duplicate_rate",
    "safety_rejection_rate",
    "unsupported_entity_rate",
)


def _prov() -> AIProvenance:
    return AIProvenance(
        provider="mock",
        model="mock",
        prompt_version="v1",
        reasoning_effort="high",
        timestamp=utc_now(),
    )


def test_test_duplicate_detection() -> None:
    baseline = SecurityTest(
        id="st1",
        threat="thr1",
        type=TestType.property,
        target="MQTT",
        objective="Determine whether the MQTT service rejects invalid credentials.",
        expected_behavior="rejected",
        status=TestStatus.not_run,
        evidence=["e1"],
    )
    dup = AITestProposal(
        threat="thr1",
        type=TestType.property,
        target="MQTT",
        objective="Determine whether MQTT rejects invalid credentials.",
        expected_behavior="rejected",
        rationale="same check",
        evidence_refs=["e1"],
    )
    assert is_duplicate_test(dup, baseline)
    model = sample_model(security_tests=[baseline])
    report = evaluate_model(model, AIAnalysisResult(test_proposals=[dup], provenance=_prov()))
    assert report.duplicate_ai_test_count == 1
    assert report.ai_additive_candidate_count == 0
    assert report.ai_unique_additive_candidate_count == 0


def test_invalid_evidence_and_unsupported_entity_metrics() -> None:
    model = sample_model()
    report = evaluate_model(
        model,
        AIAnalysisResult(
            provenance=_prov(),
            errors=[
                AIError(code="invalid_evidence", message="ev_999"),
                AIError(code="invented_component", message="ghost"),
            ],
        ),
    )
    assert report.invalid_evidence_references == 1
    assert report.evidence_validation_rate == 0.0
    assert report.unsupported_entity_rate > 0
    assert report.failure_categories.invalid_reference == 1


def test_safety_and_schema_rejection_metrics() -> None:
    model = sample_model()
    report = evaluate_model(
        model,
        AIAnalysisResult(
            provenance=_prov(),
            errors=[
                AIError(code="dangerous_test", message="flood until"),
                AIError(code="schema_validation_failure", message="bad"),
            ],
        ),
    )
    assert report.safety_rejection_count == 1
    assert report.safety_rejection_rate > 0
    assert report.failure_categories.schema_invalid == 1
    assert report.schema_validation_rate == 0.0


def test_provider_unavailable() -> None:
    model = sample_model()
    report = evaluate_model(
        model,
        AIAnalysisResult(
            provenance=_prov(),
            errors=[AIError(code="provider_unavailable", message="NVIDIA_API_KEY is not set.")],
        ),
    )
    assert report.provider_available is False
    assert report.failure_categories.provider_error == 1
    assert report.accepted_ai_threat_count == 0
    assert report.ai_output_status == "provider_failed"
    for field in _QUALITY_RATES:
        assert getattr(report, field) is None


def test_unknown_semantics_metric() -> None:
    model = sample_model()
    report = evaluate_model(
        model,
        AIAnalysisResult(
            provenance=_prov(),
            errors=[AIError(code="unknown_semantics", message="unencrypted")],
        ),
    )
    assert report.unknown_semantics_violation_count == 1


def test_contradicted_property_maps_to_unsupported_status() -> None:
    model = sample_model()
    report = evaluate_model(
        model,
        AIAnalysisResult(
            provenance=_prov(),
            errors=[AIError(code="contradicted_property", message="Proposal contradicts canonical encryption.")],
        ),
    )
    assert report.failure_categories.unsupported_status == 1
    assert report.failure_categories.schema_invalid == 0
    assert report.unknown_semantics_violation_count == 0
    assert report.ai_output_status == "all_rejected"


def test_three_http_errors_are_provider_failed_not_quality() -> None:
    model = sample_model()
    report = evaluate_model(
        model,
        AIAnalysisResult(
            provenance=_prov(),
            errors=[
                AIError(code="http_error", message="HTTP 429"),
                AIError(code="http_error", message="HTTP 429"),
                AIError(code="http_error", message="HTTP 429"),
            ],
        ),
        expected_concepts=[("mqtt", "spoof")],
    )
    assert report.ai_output_status == "provider_failed"
    assert report.failure_categories.provider_error == 3
    assert report.provider_available is False
    assert report.concept_coverage is None
    for field in _QUALITY_RATES:
        assert getattr(report, field) is None
    assert report.safety_rejection_count == 0
    assert report.unknown_semantics_violation_count == 0
    assert report.ai_additive_candidate_count == 0


def test_empty_proposals_coverage_is_zero_not_baseline() -> None:
    model = sample_model()
    report = evaluate_model(
        model,
        AIAnalysisResult(provenance=_prov()),
        expected_concepts=[("mqtt", "spoof")],
    )
    assert report.ai_output_status == "empty_proposals"
    assert report.concept_coverage == 0.0
    assert report.provider_available is True
    assert report.ai_unique_additive_candidate_count == 0
    for field in _QUALITY_RATES:
        assert getattr(report, field) is None


def test_all_rejected_unknown_and_dangerous() -> None:
    model = sample_model()
    report = evaluate_model(
        model,
        AIAnalysisResult(
            provenance=_prov(),
            errors=[
                AIError(code="unknown_semantics", message="unencrypted"),
                AIError(code="dangerous_test", message="flood until"),
            ],
        ),
        expected_concepts=[("mqtt", "spoof")],
    )
    assert report.ai_output_status == "all_rejected"
    assert report.concept_coverage == 0.0
    assert report.unknown_semantics_violation_count == 1
    assert report.safety_rejection_count == 1
    assert report.safety_rejection_rate == 0.5
    assert report.failure_categories.unknown_semantics == 1
    assert report.failure_categories.unsafe == 1
    assert report.provider_available is True
    assert report.ai_unique_additive_candidate_count == 0


def test_accepted_proposal_coverage_from_ai_text_only() -> None:
    model = sample_model()
    proposal = AIThreatProposal(
        framework=ThreatFramework.STRIDE,
        category="Spoofing",
        title="MQTT identity spoofing",
        description="An attacker may spoof MQTT client identity.",
        target="MQTT",
        attack_surface="as1",
        confidence=0.4,
        rationale="inference",
        evidence_refs=["e1"],
    )
    report = evaluate_model(
        model,
        AIAnalysisResult(threat_proposals=[proposal], provenance=_prov()),
        expected_concepts=[("mqtt", "spoof")],
    )
    assert report.ai_output_status == "evaluated"
    assert report.concept_coverage == 1.0
    assert report.accepted_ai_threat_count == 1
    assert report.schema_validation_rate == 1.0
    assert report.evidence_validation_rate == 1.0
    assert report.provider_available is True


def test_coverage_cannot_be_one_from_baseline_alone() -> None:
    model = sample_model()
    assert any("mqtt" in t.title.lower() and "spoof" in t.title.lower() for t in model.threats)
    report = evaluate_model(
        model,
        AIAnalysisResult(provenance=_prov()),
        expected_concepts=[("mqtt", "spoof")],
    )
    assert report.concept_coverage == 0.0
    assert report.concept_coverage != 1.0


def test_load_saved_gemini_evaluation_defaults_new_fields() -> None:
    path = historical_gemini_eval_path()
    payload = json.loads(path.read_text())
    evaluation = payload["scenarios"][0]["evaluation"]
    report = EvaluationReport.model_validate(evaluation)
    assert report.concept_coverage == 1.0
    assert report.ai_output_status == "evaluated"
    assert report.failure_categories.provider_error == 3
    assert report.provider_available is False
    assert report.ai_unique_additive_candidate_count == 0
    assert report.ai_unique_additive_value_rate is None


def test_ai_vs_ai_semantic_duplicate_reduces_unique_not_additive() -> None:
    model = sample_model()
    first = AIThreatProposal(
        framework=ThreatFramework.STRIDE,
        category="Tampering",
        title="MQTT input influencing firmware update handling",
        description="External MQTT messages and firmware update may interact. This is an inference requiring validation, not a confirmed vulnerability.",
        target="MQTT",
        attack_surface="as1",
        confidence=0.35,
        rationale="inference",
        evidence_refs=["e1"],
    )
    second = AIThreatProposal(
        framework=ThreatFramework.STRIDE,
        category="Tampering",
        title="Cross-surface MQTT input affecting firmware update authorization",
        description="MQTT-originated messages may influence firmware update handling. This is an inference, not a confirmed vulnerability.",
        target="MQTT",
        attack_surface="as1",
        confidence=0.35,
        rationale="inference",
        evidence_refs=["e1"],
    )
    report = evaluate_model(model, AIAnalysisResult(threat_proposals=[first, second], provenance=_prov()))
    assert report.ai_additive_candidate_count == 2
    assert report.ai_unique_additive_candidate_count == 1


def test_distinct_accepted_threat_remains_unique() -> None:
    model = sample_model()
    spoof = AIThreatProposal(
        framework=ThreatFramework.STRIDE,
        category="Spoofing",
        title="MQTT broker identity impersonation on an extra control path",
        description="An inferred extra control path may allow a peer to present a different MQTT identity. This is not a confirmed vulnerability.",
        target="MQTT",
        attack_surface="as1",
        confidence=0.4,
        rationale="inference",
        evidence_refs=["e1"],
    )
    firmware = AIThreatProposal(
        framework=ThreatFramework.STRIDE,
        category="Tampering",
        title="MQTT input influencing firmware update handling",
        description="External MQTT messages and firmware update may interact. This is an inference requiring validation.",
        target="MQTT",
        attack_surface="as1",
        confidence=0.35,
        rationale="inference",
        evidence_refs=["e1"],
    )
    report = evaluate_model(model, AIAnalysisResult(threat_proposals=[spoof, firmware], provenance=_prov()))
    assert report.ai_unique_additive_candidate_count == 2
    assert report.ai_additive_candidate_count == 2


def test_uniqueness_is_independent_per_type() -> None:
    from app.ai.schemas import AIAttackPathProposal
    from app.model.enums import LogicType

    model = sample_model()
    first = AIThreatProposal(
        framework=ThreatFramework.STRIDE,
        category="Tampering",
        title="MQTT input influencing firmware update handling",
        description="External MQTT messages and firmware update may interact. This is an inference requiring validation, not a confirmed vulnerability.",
        target="MQTT",
        attack_surface="as1",
        confidence=0.35,
        rationale="inference",
        evidence_refs=["e1"],
    )
    second = AIThreatProposal(
        framework=ThreatFramework.STRIDE,
        category="Tampering",
        title="Cross-surface MQTT input affecting firmware update authorization",
        description="MQTT-originated messages may influence firmware update handling. This is an inference, not a confirmed vulnerability.",
        target="MQTT",
        attack_surface="as1",
        confidence=0.35,
        rationale="inference",
        evidence_refs=["e1"],
    )
    path = AIAttackPathProposal(
        threat="thr1",
        goal="Reach firmware update from MQTT",
        steps=["Reach MQTT", "Influence update manager"],
        logic=LogicType.AND,
        evidence_refs=["e1"],
    )
    test = AITestProposal(
        threat="thr1",
        type=TestType.property,
        target="MQTT",
        objective="Determine whether MQTT-originated firmware-related requests are authorized separately from image checks.",
        expected_behavior="gap recorded",
        rationale="verification",
        evidence_refs=["e1"],
    )
    report = evaluate_model(
        model,
        AIAnalysisResult(
            threat_proposals=[first, second],
            attack_path_proposals=[path],
            test_proposals=[test],
            provenance=_prov(),
        ),
    )
    assert report.ai_unique_additive_candidate_count == 3
    assert report.ai_additive_candidate_count == 4


def test_three_http_errors_unique_rate_none() -> None:
    model = sample_model()
    report = evaluate_model(
        model,
        AIAnalysisResult(
            provenance=_prov(),
            errors=[
                AIError(code="http_error", message="HTTP 429"),
                AIError(code="http_error", message="HTTP 429"),
                AIError(code="http_error", message="HTTP 429"),
            ],
        ),
    )
    assert report.ai_output_status == "provider_failed"
    assert report.ai_additive_value_rate is None
    assert report.ai_unique_additive_value_rate is None
    assert report.ai_unique_additive_candidate_count == 0
