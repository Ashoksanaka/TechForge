from app.ai.schemas import AIProvenance, AIThreatProposal, utc_now
from app.evaluation.duplicates import is_duplicate_threat
from app.evaluation.evaluator import evaluate_model
from app.evaluation.metrics import EvaluationReport, quality_rate, rate
from app.model.enums import Criticality, ThreatFramework, ThreatStatus
from app.model.threats import Threat
from tests.ai.conftest import sample_model


def _prov() -> AIProvenance:
    return AIProvenance(
        provider="mock",
        model="mock",
        prompt_version="THREAT_REASONING_PROMPT_V1",
        reasoning_effort="high",
        timestamp=utc_now(),
    )


def test_report_creation_and_json() -> None:
    report = EvaluationReport(
        baseline_threat_count=1,
        ai_threat_proposal_count=1,
        accepted_ai_threat_count=1,
        rejected_ai_threat_count=0,
        duplicate_ai_threat_count=0,
        baseline_attack_tree_count=0,
        ai_attack_path_count=0,
        accepted_ai_attack_path_count=0,
        rejected_ai_attack_path_count=0,
        duplicate_ai_attack_path_count=0,
        baseline_test_count=0,
        ai_test_proposal_count=0,
        accepted_ai_test_count=0,
        rejected_ai_test_count=0,
        duplicate_ai_test_count=0,
        ai_additive_candidate_count=1,
        ai_additive_value_rate=1.0,
        ai_duplicate_rate=0.0,
        evidence_validation_rate=1.0,
        valid_evidence_references=1,
        invalid_evidence_references=0,
        schema_validation_rate=1.0,
        safety_rejection_count=0,
        safety_rejection_rate=0.0,
        unsupported_entity_rate=0.0,
        unknown_semantics_violation_count=0,
        provider_available=True,
        provider="mock",
        model="mock",
        prompt_versions="v1",
    )
    dumped = report.model_dump(mode="json")
    assert dumped["baseline_threat_count"] == 1
    assert dumped["ai_output_status"] == "evaluated"
    assert rate(0, 0) == 0.0
    assert quality_rate(0, 0) is None
    assert quality_rate(1, 2, inapplicable=True) is None
    assert quality_rate(1, 2) == 0.5


def test_threat_duplicate_and_non_duplicate() -> None:
    baseline = Threat(
        id="thr_t",
        framework=ThreatFramework.STRIDE,
        category="Tampering",
        title="MQTT message tampering",
        description="An attacker may modify MQTT traffic.",
        target="MQTT",
        attack_surface="as1",
        severity=Criticality.unknown,
        confidence=0.6,
        status=ThreatStatus.candidate,
        evidence=["e1"],
    )
    dup = AIThreatProposal(
        framework=ThreatFramework.STRIDE,
        category="Tampering",
        title="Modification of MQTT traffic",
        description="Messages on MQTT may be altered.",
        target="MQTT",
        attack_surface="as1",
        confidence=0.4,
        rationale="inference",
        evidence_refs=["e1"],
    )
    unique = AIThreatProposal(
        framework=ThreatFramework.STRIDE,
        category="Tampering",
        title="MQTT input influencing firmware update",
        description="MQTT may affect firmware update handling.",
        target="MQTT",
        attack_surface="as1",
        confidence=0.4,
        rationale="cross-path",
        evidence_refs=["e1"],
    )
    assert is_duplicate_threat(dup, baseline)
    assert not is_duplicate_threat(unique, baseline)
    model = sample_model()
    model.threats = [baseline]
    from app.ai.schemas import AIAnalysisResult

    result = evaluate_model(
        model,
        AIAnalysisResult(threat_proposals=[dup, unique], provenance=_prov()),
    )
    assert result.duplicate_ai_threat_count == 1
    assert result.ai_additive_candidate_count == 1
    assert result.ai_unique_additive_candidate_count == 1
    assert result.accepted_ai_threat_count == 2
