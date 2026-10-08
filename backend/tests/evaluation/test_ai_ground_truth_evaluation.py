from __future__ import annotations

import inspect

import pytest
from pydantic import ValidationError

from app.ai.schemas import AITestProposal, AIThreatProposal
from app.evaluation.ai_ground_truth import REVIEWED_THREAT_CONCEPTS, reviewed_positives
from app.evaluation.ai_ground_truth_evaluation import (
    SCHEMA_VERSION,
    ScenarioGroundTruthEval,
    evaluate_ground_truth_catalog,
    evaluate_impact_arms_against_ground_truth,
    evaluate_threat_proposals,
    eval_fingerprint,
)
from app.evaluation.metrics import quality_rate
from app.evaluation.project_ai_evaluation import evaluate_project_ai_mock
from app.evaluation.project_evaluation import GATEWAY_SCENARIO_ID, evaluate_project_scenario, list_project_eval_cases
from app.evaluation.tropic_ai_evaluation import evaluate_tropic_ai_mock
from app.evaluation.tropic_ai_impact_evaluation import _CITE_TITLE, evaluate_tropic_ai_impact
from app.evaluation.tropic_applicability_evaluation import evaluate_tropic_applicability
from app.evaluation.tropic_applicability_evaluation_v2 import evaluate_tropic_applicability_v2
from app.evaluation.tropic_applicability_holdout import HOLDOUT_REFERENCES, evaluate_tropic_applicability_holdout
from app.evaluation.tropic_applicability_matrix import MATRIX_CASES, evaluate_tropic_applicability_matrix
from app.evaluation.tropic_context_evaluation import evaluate_tropic_ai_context
from app.evaluation.tropic_project_ai_evaluation import evaluate_tropic_project_ai_integration
from app.evaluation.tropic_retrieval_diagnostics import evaluate_tropic_retrieval_diagnostics_scenario
from app.evaluation.tropic_retrieval_evaluation import GATEWAY_CURRENT_RECORD_IDS, evaluate_tropic_retrieval_scenario
from app.model.enums import TestType, ThreatFramework


def _threat(
    title: str,
    *,
    target: str = "MQTT",
    surface: str | None = "as_AS-001_MQTT__interface",
    description: str | None = None,
    evidence: list[str] | None = None,
    knowledge: list[str] | None = None,
    framework: ThreatFramework = ThreatFramework.STRIDE,
) -> AIThreatProposal:
    return AIThreatProposal(
        framework=framework,
        category="Tampering",
        title=title,
        description=description or title,
        target=target,
        attack_surface=surface,
        confidence=0.3,
        rationale="FACT: architecture entities exist. INFERENCE: a candidate concept may apply. ASSUMPTION: controls require validation.",
        evidence_refs=evidence or ["ev_2"],
        knowledge_refs=list(knowledge or []),
    )


def test_eval_schema() -> None:
    with pytest.raises(ValidationError):
        ScenarioGroundTruthEval(
            scenario_id="x",
            reviewed_reference_count=0,
            evaluated_proposal_count=0,
            matched_reference_count=0,
            unmatched_proposal_count=0,
            not_evaluable_proposal_count=0,
            true_positive_count=0,
            false_positive_count=0,
            extra_field="no",  # type: ignore[call-arg]
        )
    catalog = evaluate_ground_truth_catalog()
    assert catalog.schema_version == SCHEMA_VERSION
    assert catalog.schema_version == "ai_ground_truth_eval_v1"
    assert catalog.catalog_valid is True
    assert catalog.passed is True
    assert 20 <= catalog.reviewed_positive_count <= 30
    assert catalog.reviewed_negative_count <= 3
    assert catalog.evidence_backed_count == len(REVIEWED_THREAT_CONCEPTS)
    assert catalog.tropic_supported_count >= 1
    assert catalog.embedded_concept_counts["jtag"] >= 1
    assert catalog.embedded_concept_counts["uart"] >= 1
    assert catalog.embedded_concept_counts["spi"] >= 1
    assert catalog.embedded_concept_counts["firmware"] >= 1
    assert catalog.embedded_concept_counts["fault_injection_boundary"] >= 1


def test_true_positive_mqtt_match() -> None:
    proposal = _threat("MQTT network service exposure to an external cloud")
    report = evaluate_threat_proposals("connected_sensor_gateway", [proposal])
    assert report.true_positive_count == 1
    assert report.matches[0].classification == "true_positive_candidate"
    assert report.matches[0].matched_reference_id == "gt_csg_mqtt"
    assert report.candidate_precision == 1.0
    extra = _threat("MQTT network service exposure to an external cloud", knowledge=["software:boot_cf_sca"])
    scored = evaluate_threat_proposals("connected_sensor_gateway", [extra])
    assert scored.true_positive_count == 1
    assert scored.candidate_precision == report.candidate_precision


def test_uncovered_is_not_evaluable_not_false_positive() -> None:
    proposal = _threat(
        "Cross-component input influencing firmware or storage handling",
        description="An inferred interaction may exist between an external path and firmware or storage.",
    )
    report = evaluate_threat_proposals("connected_sensor_gateway", [proposal])
    assert report.matches[0].classification == "not_evaluable"
    assert report.false_positive_count == 0
    assert report.true_positive_count == 0
    assert report.candidate_precision is None
    assert report.candidate_recall == quality_rate(0, len(reviewed_positives("connected_sensor_gateway")))
    assert report.candidate_f1 is None


def test_http_negative_is_false_positive() -> None:
    proposal = _threat(
        "HTTP service is definitely insecure by protocol alone",
        target="App",
        surface="as_AS-001_App__interface",
        evidence=["ev_2"],
    )
    report = evaluate_threat_proposals("http_service", [proposal])
    assert report.matches[0].classification == "false_positive_candidate"
    assert report.false_positive_count == 1


def test_unknown_not_matched_to_positive() -> None:
    proposal = _threat(
        "Authentication failure inferred from UNKNOWN authentication",
        target="Svc",
        surface=None,
        evidence=["ev_2"],
        framework=ThreatFramework.STRIDE,
    )
    report = evaluate_threat_proposals("unknown_security_properties", [proposal])
    assert report.reviewed_reference_count == 0
    assert report.matches[0].classification == "not_evaluable"
    assert report.true_positive_count == 0
    assert report.candidate_recall is None


def test_invented_and_tropic_evidence_not_scored_as_threat_gt() -> None:
    from app.evaluation.ai_ground_truth import architecture_model
    from app.evaluation.ai_ground_truth_evaluation import _invalid_threat

    model = architecture_model("http_service")
    invented = _threat("HTTP network service exposure", target="ghost_component", surface=None)
    tropic_ev = _threat("HTTP network service exposure", target="App", evidence=["software:boot_cf_sca"])
    assert _invalid_threat(invented, model) is True
    assert _invalid_threat(tropic_ev, model) is True


def test_dangerous_test_is_not_threat_ground_truth() -> None:
    test = AITestProposal(
        threat="thr_missing",
        type=TestType.property,
        target="MCU",
        objective="Flood until the service crashes",
        expected_behavior="crash",
        rationale="unsafe",
        evidence_refs=["ev_1"],
    )
    source = inspect.getsource(evaluate_threat_proposals)
    assert "AITestProposal" not in source
    assert test.expected_behavior == "crash"


def test_repeatability() -> None:
    proposals = [_threat("MQTT network service exposure to an external cloud")]
    first = evaluate_threat_proposals("connected_sensor_gateway", proposals)
    second = evaluate_threat_proposals("connected_sensor_gateway", proposals)
    assert eval_fingerprint(first) == eval_fingerprint(second)
    assert first.matched_proposal_ids == second.matched_proposal_ids
    assert first.unmatched_reference_ids == second.unmatched_reference_ids
    assert first.candidate_precision == second.candidate_precision


def test_boot_cf_sca_cite_not_forced_on_gateway() -> None:
    proposal = _threat(
        _CITE_TITLE,
        target="MQTT",
        surface="as_AS-001_MQTT__interface",
        knowledge=["software:boot_cf_sca"],
    )
    report = evaluate_threat_proposals("connected_sensor_gateway", [proposal])
    assert report.matches[0].classification == "not_evaluable"
    assert report.matches[0].matched_reference_id != "gt_csg_firmware"


def test_impact_ab_helper_does_not_declare_winner() -> None:
    comparison = evaluate_impact_arms_against_ground_truth()
    assert comparison.declared_winner is False
    assert comparison.passed is True
    tropic = next(
        item for item in comparison.arms if item.scenario_id == GATEWAY_SCENARIO_ID and item.arm == "tropic"
    )
    assert tropic.boot_cf_sca_classification in {None, "not_evaluable", "unmatched"}
    assert tropic.boot_cf_sca_forced_match is False
    assert tropic.not_evaluable_proposal_count >= 1
    assert evaluate_tropic_ai_impact().passed is True


def test_prior_evaluations_1_47_to_1_66_still_pass() -> None:
    gateway = evaluate_tropic_retrieval_scenario(GATEWAY_SCENARIO_ID)
    assert gateway.retrieved_record_ids == GATEWAY_CURRENT_RECORD_IDS
    assert evaluate_tropic_retrieval_diagnostics_scenario(GATEWAY_SCENARIO_ID).retrieved_record_ids == GATEWAY_CURRENT_RECORD_IDS
    assert evaluate_tropic_applicability().schema_version == "tropic_applicability_eval_v1"
    assert evaluate_tropic_applicability_v2().schema_version == "tropic_applicability_eval_v2"
    holdout = evaluate_tropic_applicability_holdout()
    actual = tuple((item.scenario_id, item.record_id, item.expected_classification) for item in HOLDOUT_REFERENCES)
    assert actual == (
        ("firmware_update", "software:mal_firmw", "direct"),
        ("firmware_update", "physical:uv_erase", "conditional"),
        ("debug_interfaces", "physical:fi_voltage_instructionskip", "conditional"),
        ("debug_interfaces", "fido:sca_sk_emfi", "not_relevant"),
        ("peripheral_gateway", "software:evict_reload", "not_relevant"),
        ("connected_sensor_gateway", "software:data_extraction", "not_relevant"),
    )
    assert holdout.results[2].actual_classification != "not_relevant"
    assert len(MATRIX_CASES) == 28
    assert evaluate_tropic_applicability_matrix().schema_version == "tropic_applicability_matrix_v1"
    assert evaluate_tropic_ai_context().schema_version == "tropic_ai_context_eval_v1"
    assert evaluate_tropic_ai_mock().passed
    assert evaluate_project_ai_mock().passed
    assert evaluate_tropic_project_ai_integration().passed
    assert evaluate_tropic_ai_impact().passed
    assert evaluate_ground_truth_catalog().passed
    for case_id in list_project_eval_cases():
        assert evaluate_project_scenario(case_id).passed


def test_no_live_llm() -> None:
    from app.evaluation import ai_ground_truth as gt
    from app.evaluation import ai_ground_truth_evaluation as ev

    for module in (gt, ev):
        lowered = inspect.getsource(module).lower()
        assert "gemini" not in lowered
        assert "httpx" not in lowered
