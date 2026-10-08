from __future__ import annotations

import inspect
import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from app.ai.provider import MockLLMProvider, StructuredGeneration
from app.ai.schemas import AIThreatProposal
from app.evaluation.ai_concept_aliases import CONCEPT_ALIASES
from app.evaluation.ai_ground_truth import FROZEN_REVIEWED_THREAT_CONCEPT_IDS, REVIEWED_THREAT_CONCEPTS, TASK_1_66_ITEM_IDS
from app.evaluation.ai_ground_truth_evaluation import evaluate_ground_truth_catalog, evaluate_threat_proposals, match_reference
from app.evaluation.ai_ground_truth_expansion import TASK_1_74_EXPANSION_ITEM_IDS, expanded_items_for_scenario
from app.evaluation.ground_truth_expansion import evaluate_ground_truth_expansion
from app.evaluation.live_llm_expanded_gt_pilot import (
    PILOT_SCENARIOS,
    SCHEMA_VERSION,
    LiveLlmExpandedGtPilot,
    format_expanded_gt_pilot_summary,
    run_live_llm_expanded_gt_pilot,
)
from app.evaluation.live_llm_pilot import SCHEMA_VERSION as PILOT_SCHEMA
from app.evaluation.project_evaluation import evaluate_project_scenario
from app.evaluation.tropic_ai_grounded_impact import evaluate_tropic_ai_grounded_impact
from app.evaluation.tropic_ai_impact_evaluation import evaluate_tropic_ai_impact
from app.evaluation.unified_research_benchmark import evaluate_unified_research_benchmark
from app.model.enums import ThreatFramework


@pytest.fixture
def mock_interval(monkeypatch) -> None:
    monkeypatch.setenv("LLM_REQUEST_INTERVAL_SECONDS", "0")


def _proposal(title: str, target: str) -> AIThreatProposal:
    return AIThreatProposal(
        framework=ThreatFramework.STRIDE,
        category="Denial of Service",
        title=title,
        description="FACT: architecture entities exist. INFERENCE: a candidate concept may apply.",
        target=target,
        confidence=0.4,
        rationale="FACT: architecture entities exist. INFERENCE: a candidate concept may apply. ASSUMPTION: validation is required.",
        evidence_refs=["ev_1"],
    )


def test_schema_and_offline_pilot(mock_interval) -> None:
    with pytest.raises(ValidationError):
        LiveLlmExpandedGtPilot(  # type: ignore[call-arg]
            experiment_status="completed",
            model="mock",
            request_interval_seconds=0,
            extra_field="no",
        )
    report = run_live_llm_expanded_gt_pilot(MockLLMProvider())
    assert report.schema_version == SCHEMA_VERSION
    assert PILOT_SCHEMA == "live_llm_pilot_v1"
    assert report.scenario_ids == list(PILOT_SCENARIOS)
    assert len(report.scenarios) == 3
    assert report.declared_winner is False
    assert report.secrets_redacted is True
    summary = format_expanded_gt_pilot_summary(report)
    assert "winner=False" in summary
    assert "better" not in summary.lower()
    for item in report.scenarios:
        if item.control.ai_output_status != "provider_failed":
            assert item.control_dual.expanded.evaluated is True
            assert item.control_dual.frozen.evaluated is True


def test_frozen_vs_expanded_evaluator_selection() -> None:
    proposal = _proposal("Denial of service on Sensor Handler", "Handler")
    frozen = evaluate_threat_proposals("connected_sensor_gateway", [proposal])
    expanded = evaluate_threat_proposals(
        "connected_sensor_gateway",
        [proposal],
        references=expanded_items_for_scenario("connected_sensor_gateway"),
    )
    assert frozen.true_positive_count == 0
    assert frozen.matches[0].classification == "not_evaluable"
    assert expanded.true_positive_count == 1
    assert expanded.matches[0].classification == "true_positive_candidate"
    inspect.getsource(match_reference)


def test_provider_failure_not_quality(mock_interval) -> None:
    failed = StructuredGeneration(
        ok=False,
        error_code="http_error",
        error_message="Gemini API returned HTTP 503.",
        provider="gemini",
        http_status=503,
    )
    report = run_live_llm_expanded_gt_pilot(MockLLMProvider({"threats": failed, "paths": failed, "tests": failed}))
    assert report.experiment_status == "provider_failed"
    arm = report.scenarios[0].control
    assert arm.ai_output_status == "provider_failed"
    assert report.scenarios[0].control_dual.expanded.evaluated is False
    assert report.scenarios[0].control_dual.frozen.evaluated is False
    assert report.control_totals.candidate_precision is None
    assert report.declared_winner is False
    assert arm.request_results[0].failure_class == "model_unavailable"


def test_tropic_boundary_and_invariance(mock_interval) -> None:
    report = run_live_llm_expanded_gt_pilot(MockLLMProvider())
    assert report.invariants_ok is True
    assert report.gateway_counts_ok is True
    assert report.gateway_context_ok is True
    assert report.fido_dma_excluded is True
    for item in report.scenarios:
        assert item.control.invariant and item.tropic.invariant
        assert item.control.tropic_ids_in_evidence is False
        assert item.tropic.tropic_ids_in_evidence is False
        context = set(item.tropic.tropic_context.context_record_ids)
        for row in item.proposal_evals:
            assert row.tropic_in_evidence is False
            if row.arm == "tropic" and row.knowledge_refs:
                assert set(row.knowledge_refs) <= context


def test_artifacts_redact_secrets(mock_interval, tmp_path: Path) -> None:
    report = run_live_llm_expanded_gt_pilot(MockLLMProvider(), write_files=True, output_dir=tmp_path)
    files = list(tmp_path.glob("live_llm_expanded_gt_pilot_*.json"))
    assert files
    json_path = files[0]
    md_path = json_path.with_name(json_path.stem + "_summary.md")
    blob = json_path.read_text() + md_path.read_text()
    payload = json.loads(json_path.read_text())
    assert "GEMINI_API_KEY" not in blob
    assert "NVIDIA_API_KEY" not in blob
    assert "Bearer " not in blob
    assert payload["declared_winner"] is False
    assert payload["secrets_redacted"] is True
    assert report.experiment_status in {"completed", "partially_completed", "provider_failed", "configuration_failed"}


def test_no_live_httpx_in_runner() -> None:
    from app.evaluation import live_llm_expanded_gt_pilot as module

    assert "httpx" not in inspect.getsource(module.run_live_llm_expanded_gt_pilot)
    assert "complete_gemini" not in inspect.getsource(module.run_live_llm_expanded_gt_pilot)


def test_frozen_prior_tasks_and_gateway() -> None:
    assert len(REVIEWED_THREAT_CONCEPTS) == 32
    assert FROZEN_REVIEWED_THREAT_CONCEPT_IDS == tuple(item.id for item in REVIEWED_THREAT_CONCEPTS)
    assert len(TASK_1_66_ITEM_IDS) == 19
    assert len(TASK_1_74_EXPANSION_ITEM_IDS) == 20
    assert len(CONCEPT_ALIASES) == 21
    assert evaluate_tropic_ai_impact().passed is True
    assert evaluate_tropic_ai_grounded_impact().passed is True
    assert evaluate_unified_research_benchmark().passed is True
    assert evaluate_ground_truth_catalog().passed is True
    assert evaluate_ground_truth_expansion().passed is True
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
