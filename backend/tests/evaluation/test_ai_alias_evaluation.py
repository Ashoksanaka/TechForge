from __future__ import annotations

import inspect
import json

import pytest
from pydantic import ValidationError

from app.ai.schemas import AIThreatProposal
from app.evaluation.ai_alias_evaluation import (
    SCHEMA_VERSION,
    AliasEvaluationReport,
    evaluate_live_alias_diagnostics,
    evaluate_threat_proposals_with_reviewed_aliases,
    format_alias_diagnostics_summary,
)
from app.evaluation.ai_ground_truth import REVIEWED_THREAT_CONCEPTS, TASK_1_66_ITEM_IDS
from app.evaluation.ai_ground_truth_evaluation import evaluate_ground_truth_catalog, evaluate_threat_proposals, match_reference
from app.evaluation.live_llm_diagnostics import SCHEMA_VERSION as DIAG_SCHEMA
from app.evaluation.live_llm_diagnostics import evaluate_live_llm_diagnostics
from app.evaluation.project_evaluation import evaluate_project_scenario
from app.evaluation.tropic_ai_grounded_impact import evaluate_tropic_ai_grounded_impact
from app.evaluation.tropic_ai_impact_evaluation import evaluate_tropic_ai_impact
from app.evaluation.unified_research_benchmark import evaluate_unified_research_benchmark
from app.model.enums import ThreatFramework
from tests.evaluation.historical_artifacts import historical_live_llm_pilot_path


def _proposal(title: str, target: str, framework: ThreatFramework = ThreatFramework.STRIDE, surface: str | None = None) -> AIThreatProposal:
    return AIThreatProposal(
        framework=framework,
        category="Tampering",
        title=title,
        description="FACT: architecture entities exist. INFERENCE: a candidate concept may apply.",
        target=target,
        attack_surface=surface,
        confidence=0.4,
        rationale="FACT: architecture entities exist. INFERENCE: a candidate concept may apply. ASSUMPTION: validation is required.",
        evidence_refs=["ev_1"],
    )


def test_schema_no_winner_and_strict_api_unchanged() -> None:
    with pytest.raises(ValidationError):
        AliasEvaluationReport(counts={"strict_match_count": 0}, extra_field="no")  # type: ignore[arg-type]
    assert SCHEMA_VERSION == "ai_alias_eval_v1"
    assert DIAG_SCHEMA == "live_llm_diagnostics_v1"
    source = inspect.getsource(inspect.getmodule(evaluate_threat_proposals_with_reviewed_aliases)).lower()
    assert "httpx" not in source
    assert "gemini" not in source
    inspect.getsource(match_reference)
    inspect.getsource(evaluate_threat_proposals)


def test_jtag_alias_framework_mismatch_not_silent() -> None:
    proposal = _proposal(
        "Unauthorized MCU control and memory access via JTAG interface",
        "MCU",
        ThreatFramework.STRIDE_EMB3D,
    )
    report = evaluate_threat_proposals_with_reviewed_aliases("debug_interfaces", [proposal])
    row = report.proposals[0]
    assert row.strict_classification == "not_evaluable"
    assert row.alias_classification == "framework_mismatch"
    assert row.reviewed_alias_match is True
    assert row.reviewed_concept_match is False
    assert "alias_match_framework_mismatch" in row.rejection_reasons


def test_fi_does_not_alias_to_jtag_or_uart() -> None:
    fi = _proposal("JTAG interface reactivation on MCU via physical fault injection", "MCU", ThreatFramework.EMB3D)
    skip = _proposal("Instruction skip fault injection on MCU to bypass UART console authentication", "MCU", ThreatFramework.EMB3D)
    for proposal in (fi, skip):
        report = evaluate_threat_proposals_with_reviewed_aliases("debug_interfaces", [proposal])
        assert report.proposals[0].alias_classification == "uncovered_concept"
        assert report.proposals[0].reviewed_concept_match is False


def test_live_artifact_strict_still_zero_tp() -> None:
    path = historical_live_llm_pilot_path()
    payload = json.loads(path.read_text())
    total = 0
    tp = 0
    for item in payload["scenarios"]:
        for arm in ("control", "tropic"):
            proposals = [
                AIThreatProposal.model_validate(summary["sanitized"])
                for summary in item[arm].get("proposal_summaries") or []
            ]
            total += len(proposals)
            scored = evaluate_threat_proposals(item["scenario_id"], proposals)
            tp += scored.true_positive_count
            alias = evaluate_threat_proposals_with_reviewed_aliases(item["scenario_id"], proposals, arm=arm)
            assert alias.counts.strict_match_count == scored.true_positive_count
    assert total == 14
    assert tp == 0
    report = evaluate_live_alias_diagnostics(path)
    assert report.declared_winner is False
    assert report.counts.strict_match_count == 0
    summary = format_alias_diagnostics_summary(report)
    assert "winner=False" in summary
    assert "TROPIC improved" not in summary
    diagnostics = evaluate_live_llm_diagnostics(path)
    assert diagnostics.declared_winner is False
    assert diagnostics.aggregate.total_true_positive_candidates == 0


def test_frozen_gt_and_prior_tasks() -> None:
    assert len(REVIEWED_THREAT_CONCEPTS) == 32
    assert len(TASK_1_66_ITEM_IDS) == 19
    assert evaluate_tropic_ai_impact().passed is True
    assert evaluate_tropic_ai_grounded_impact().passed is True
    assert evaluate_unified_research_benchmark().passed is True
    assert evaluate_ground_truth_catalog().passed is True
    inspect.getsource(match_reference)
    counts = evaluate_project_scenario("connected_sensor_gateway_analysis_only").analysis.actual_counts
    assert (
        counts.component_count,
        counts.interface_count,
        counts.data_flow_count,
        counts.attack_surface_count,
        counts.threat_count,
        counts.attack_tree_count,
        counts.security_test_count,
        counts.validation_result_count,
    ) == (6, 4, 8, 15, 58, 58, 117, 117)
