from __future__ import annotations

import inspect
import json

import pytest
from pydantic import ValidationError

from app.evaluation.ai_ground_truth import REVIEWED_THREAT_CONCEPTS, TASK_1_66_ITEM_IDS
from app.evaluation.ai_ground_truth_evaluation import evaluate_ground_truth_catalog, match_reference
from app.evaluation.live_llm_diagnostics import (
    SCHEMA_VERSION,
    LiveLlmDiagnostics,
    evaluate_live_llm_diagnostics,
    format_live_llm_diagnostics_summary,
)
from app.evaluation.live_llm_pilot import SCHEMA_VERSION as PILOT_SCHEMA
from app.evaluation.project_evaluation import evaluate_project_scenario
from app.evaluation.tropic_ai_grounded_impact import evaluate_tropic_ai_grounded_impact
from app.evaluation.tropic_ai_impact_evaluation import evaluate_tropic_ai_impact
from app.evaluation.unified_research_benchmark import evaluate_unified_research_benchmark
from tests.evaluation.historical_artifacts import historical_live_llm_pilot_path


def test_schema_and_offline_source() -> None:
    with pytest.raises(ValidationError):
        LiveLlmDiagnostics(
            source_artifact="x",
            aggregate={  # type: ignore[arg-type]
                "total_accepted_threats": 0,
                "total_not_evaluable": 0,
                "total_false_positive_candidates": 0,
                "total_true_positive_candidates": 0,
                "framework_matches": 0,
                "target_matches": 0,
                "surface_matches": 0,
                "concept_matches": 0,
                "target_mismatch_count": 0,
                "framework_mismatch_count": 0,
                "concept_mismatch_count": 0,
                "multiple_mismatch_count": 0,
                "ground_truth_coverage_gap_count": 0,
                "valid_knowledge_refs": 0,
                "invalid_knowledge_refs": 0,
                "architecture_supported_targets": 0,
            },
            extra_field="no",  # type: ignore[call-arg]
        )
    source = inspect.getsource(inspect.getmodule(evaluate_live_llm_diagnostics))
    lowered = source.lower()
    assert "gemini" not in inspect.getsource(evaluate_live_llm_diagnostics).lower()
    assert "httpx" not in lowered
    assert "complete_gemini" not in lowered
    assert SCHEMA_VERSION == "live_llm_diagnostics_v1"
    assert PILOT_SCHEMA == "live_llm_pilot_v1"


def test_artifact_optional_or_analyzed() -> None:
    path = historical_live_llm_pilot_path()
    report = evaluate_live_llm_diagnostics(path)
    assert report.schema_version == SCHEMA_VERSION
    assert report.declared_winner is False
    assert report.aggregate.total_accepted_threats == len(
        [item for scenario in report.scenarios for item in scenario.proposals]
    )
    assert report.aggregate.total_accepted_threats >= 1
    assert all(item.gt_classification for scenario in report.scenarios for item in scenario.proposals)
    assert all(item.rejection_reasons or item.matched_ground_truth_ids for scenario in report.scenarios for item in scenario.proposals)
    assert report.aggregate.total_false_positive_candidates == 0
    summary = format_live_llm_diagnostics_summary(report)
    assert "winner=False" in summary
    blob = json.dumps(report.model_dump(mode="json"))
    assert "GEMINI_API_KEY" not in blob
    assert "NVIDIA_API_KEY" not in blob
    assert "Bearer " not in blob
    tropic_rows = [item for scenario in report.scenarios for item in scenario.proposals if item.arm == "tropic"]
    for item in tropic_rows:
        if item.knowledge_refs:
            assert item.attribution in {"valid_context_reference", "invalid_context_reference"}
            assert not any(ref.startswith(("physical:", "software:", "fido:")) for ref in item.evidence_refs)


def test_frozen_1_65_to_1_70_and_gateway() -> None:
    assert len(REVIEWED_THREAT_CONCEPTS) == 32
    assert len(TASK_1_66_ITEM_IDS) == 19
    assert evaluate_tropic_ai_impact().passed is True
    assert evaluate_tropic_ai_grounded_impact().passed is True
    assert evaluate_unified_research_benchmark().passed is True
    assert evaluate_ground_truth_catalog().passed is True
    inspect.getsource(match_reference)
    gateway = evaluate_project_scenario("connected_sensor_gateway_analysis_only")
    counts = gateway.analysis.actual_counts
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
