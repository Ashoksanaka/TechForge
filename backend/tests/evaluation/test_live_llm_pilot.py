from __future__ import annotations

import inspect
import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from app.ai.provider import MockLLMProvider, StructuredGeneration
from app.evaluation.ai_ground_truth import REVIEWED_THREAT_CONCEPTS, TASK_1_66_ITEM_IDS
from app.evaluation.ai_ground_truth_evaluation import evaluate_ground_truth_catalog
from app.evaluation.live_llm_pilot import (
    PILOT_SCENARIOS,
    SCHEMA_VERSION,
    LiveLlmPilot,
    format_live_llm_pilot_summary,
    run_live_llm_pilot,
)
from app.evaluation.tropic_ai_grounded_impact import evaluate_tropic_ai_grounded_impact
from app.evaluation.tropic_ai_impact_evaluation import GATEWAY_AI_CONTEXT_RECORD_IDS, evaluate_tropic_ai_impact
from app.evaluation.unified_research_benchmark import evaluate_unified_research_benchmark
from tests.evaluation.historical_artifacts import historical_gemini_eval_path


@pytest.fixture
def mock_interval(monkeypatch) -> None:
    monkeypatch.setenv("LLM_REQUEST_INTERVAL_SECONDS", "0")


def test_schema_three_scenarios_two_arms_no_winner(mock_interval) -> None:
    with pytest.raises(ValidationError):
        LiveLlmPilot(
            experiment_status="completed",
            model="mock",
            request_interval_seconds=0,
            extra_field="no",  # type: ignore[call-arg]
        )
    report = run_live_llm_pilot(MockLLMProvider())
    assert report.schema_version == SCHEMA_VERSION
    assert report.schema_version == "live_llm_pilot_v1"
    assert report.scenario_ids == list(PILOT_SCENARIOS)
    assert report.scenario_ids == ["connected_sensor_gateway", "firmware_update", "debug_interfaces"]
    assert len(report.scenarios) == 3
    for item in report.scenarios:
        assert item.control.arm == "control"
        assert item.tropic.arm == "tropic"
        assert item.control.tropic_context.context_record_ids == []
        assert item.control.tropic_context.enabled is False
    assert report.declared_winner is False
    summary = format_live_llm_pilot_summary(report)
    assert "winner=False" in summary
    assert "better" not in summary.lower()


def test_gateway_context_and_invariance(mock_interval) -> None:
    report = run_live_llm_pilot(MockLLMProvider())
    assert report.gateway_counts_ok is True
    assert report.gateway_context_ok is True
    assert report.fido_dma_excluded is True
    assert report.invariants_ok is True
    gateway = next(item for item in report.scenarios if item.scenario_id == "connected_sensor_gateway")
    assert gateway.tropic_context.candidate_count == 12
    assert gateway.tropic_context.applicable_count == 7
    assert gateway.tropic_context.direct_count == 4
    assert gateway.tropic_context.conditional_count == 3
    assert gateway.tropic_context.not_relevant_count == 5
    assert gateway.tropic_context.context_record_ids == GATEWAY_AI_CONTEXT_RECORD_IDS
    assert gateway.tropic_context.leakage_count == 0
    assert all(not item.startswith("fido:") for item in gateway.tropic.tropic_context.context_record_ids)
    assert "software:bus_contention" not in gateway.tropic.tropic_context.context_record_ids
    assert gateway.tropic.tropic_context.context_record_ids == GATEWAY_AI_CONTEXT_RECORD_IDS
    assert gateway.control.request_count == 3
    assert gateway.tropic.request_count == 3
    assert all(item.invariant for item in report.scenarios)
    assert all(not item.control.tropic_ids_in_evidence and not item.tropic.tropic_ids_in_evidence for item in report.scenarios)


def test_provider_failure_is_not_quality(mock_interval) -> None:
    failed = StructuredGeneration(
        ok=False,
        error_code="http_error",
        error_message="Gemini API returned HTTP 429.",
        provider="gemini",
        http_status=429,
    )
    report = run_live_llm_pilot(MockLLMProvider({"threats": failed, "paths": failed, "tests": failed}))
    assert report.experiment_status == "provider_failed"
    arm = report.scenarios[0].control
    assert arm.ai_output_status == "provider_failed"
    assert arm.ground_truth.evaluated is False
    assert arm.ground_truth.candidate_precision is None
    assert arm.ground_truth.false_positive_count is None
    assert arm.request_results
    assert arm.request_results[0].failure_class == "rate_limited"
    assert report.scenarios[0].comparison.quality_comparable is False


def test_configuration_failed_without_key(monkeypatch, mock_interval) -> None:
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    report = run_live_llm_pilot(None)
    assert report.experiment_status == "configuration_failed"
    assert all(item.control.skipped and item.tropic.skipped for item in report.scenarios)
    assert report.declared_winner is False
    assert report.gateway_context_ok is True


def test_artifacts_redact_secrets_and_pytest_does_not_require_live(mock_interval, tmp_path: Path) -> None:
    report = run_live_llm_pilot(MockLLMProvider(), write_files=True, output_dir=tmp_path)
    files = list(tmp_path.glob("live_llm_pilot_*.json"))
    assert files
    json_path = files[0]
    md_path = json_path.with_name(json_path.stem + "_summary.md")
    if not md_path.exists():
        md_files = list(tmp_path.glob("live_llm_pilot_*_summary.md"))
        md_path = md_files[0]
    payload = json.loads(json_path.read_text())
    blob = json_path.read_text() + md_path.read_text()
    assert "GEMINI_API_KEY" not in blob
    assert "NVIDIA_API_KEY" not in blob
    assert "Bearer " not in blob
    assert payload["declared_winner"] is False
    assert report.experiment_status in {"completed", "partially_completed", "provider_failed", "configuration_failed"}


def test_no_live_httpx_in_pilot_runner() -> None:
    from app.evaluation import live_llm_pilot as module

    runner = inspect.getsource(module.run_live_llm_pilot)
    assert "httpx" not in runner
    assert "GEMINI_API_KEY" not in inspect.getsource(module.RecordingLLMProvider)


def test_frozen_offline_evaluations() -> None:
    assert len(REVIEWED_THREAT_CONCEPTS) == 32
    assert len(TASK_1_66_ITEM_IDS) == 19
    assert evaluate_tropic_ai_impact().passed is True
    assert evaluate_tropic_ai_grounded_impact().passed is True
    assert evaluate_unified_research_benchmark().passed is True
    assert evaluate_ground_truth_catalog().passed is True


def test_historical_live_artifact_remains_optional() -> None:
    path = historical_gemini_eval_path()
    assert path.is_file()
