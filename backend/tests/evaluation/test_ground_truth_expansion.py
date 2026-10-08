from __future__ import annotations

import inspect

import pytest
from pydantic import ValidationError

from app.evaluation.ai_concept_aliases import CONCEPT_ALIASES
from app.evaluation.ai_ground_truth import (
    FROZEN_REVIEWED_THREAT_CONCEPT_IDS,
    REVIEWED_THREAT_CONCEPTS,
    TASK_1_66_ITEM_IDS,
)
from app.evaluation.ai_ground_truth_evaluation import evaluate_ground_truth_catalog, evaluate_threat_proposals, match_reference
from app.evaluation.ai_ground_truth_expansion import (
    TASK_1_74_EXPANSION_ITEM_IDS,
    TASK_1_74_EXPANSION_ITEMS,
    expanded_items_for_scenario,
    validate_expansion_against_models,
)
from app.evaluation.ground_truth_expansion import (
    SCHEMA_VERSION,
    GroundTruthExpansionReport,
    evaluate_ground_truth_expansion,
)
from app.evaluation.project_evaluation import evaluate_project_scenario
from app.evaluation.tropic_ai_grounded_impact import evaluate_tropic_ai_grounded_impact
from app.evaluation.tropic_ai_impact_evaluation import evaluate_tropic_ai_impact
from app.evaluation.unified_research_benchmark import evaluate_unified_research_benchmark
from tests.evaluation.historical_artifacts import historical_live_llm_pilot_path


def test_schema_and_frozen_baseline() -> None:
    with pytest.raises(ValidationError):
        GroundTruthExpansionReport(  # type: ignore[call-arg]
            frozen_item_count=0,
            expansion_item_count=0,
            frozen_catalog={
                "total_items": 0,
                "reviewed_positive": 0,
                "reviewed_negative": 0,
                "not_reviewed": 0,
            },
            extra_field="no",
        )
    assert len(REVIEWED_THREAT_CONCEPTS) == 32
    assert FROZEN_REVIEWED_THREAT_CONCEPT_IDS == tuple(item.id for item in REVIEWED_THREAT_CONCEPTS)
    assert TASK_1_66_ITEM_IDS == FROZEN_REVIEWED_THREAT_CONCEPT_IDS[:19]
    assert len(CONCEPT_ALIASES) == 21
    assert not set(TASK_1_74_EXPANSION_ITEM_IDS) & set(FROZEN_REVIEWED_THREAT_CONCEPT_IDS)
    assert not validate_expansion_against_models()
    inspect.getsource(match_reference)
    source = inspect.getsource(inspect.getmodule(evaluate_ground_truth_expansion)).lower()
    assert "httpx" not in source
    assert "complete_gemini" not in source


def test_expansion_evidence_and_boundaries() -> None:
    for item in TASK_1_74_EXPANSION_ITEMS:
        assert item.claim_level == "candidate_threat"
        assert all(not ref.startswith(("physical:", "software:", "fido:")) for ref in item.architecture_evidence_refs)
        for ref in item.knowledge_refs:
            assert ref.startswith(("physical:", "software:", "fido:"))
    titles = " ".join(item.title.lower() for item in TASK_1_74_EXPANSION_ITEMS)
    assert "fault injection" in titles
    assert "side-channel" in titles or "side channel" in titles
    assert "denial of service" in titles
    assert "dma" in titles
    assert "secure boot" in titles
    fi_pos = [
        item
        for item in TASK_1_74_EXPANSION_ITEMS
        if item.review_category == "reviewed_positive" and "fault injection" in item.title.lower()
    ]
    assert fi_pos == []
    assert any(item.id == "gt74_csg_spi_not_dma" and item.review_category == "reviewed_negative" for item in TASK_1_74_EXPANSION_ITEMS)


def test_expansion_repeatable_and_live_optional() -> None:
    report = evaluate_ground_truth_expansion()
    again = evaluate_ground_truth_expansion()
    assert report.repeatable is True
    assert report.passed is True
    assert report.schema_version == SCHEMA_VERSION
    assert report.model_dump(mode="json") == again.model_dump(mode="json")
    assert report.frozen_item_count == 32
    assert report.expansion_item_count == len(TASK_1_74_EXPANSION_ITEM_IDS)
    frozen = evaluate_threat_proposals("debug_interfaces", [])
    expanded = evaluate_threat_proposals(
        "debug_interfaces", [], references=expanded_items_for_scenario("debug_interfaces")
    )
    assert frozen.true_positive_count == 0
    assert expanded.true_positive_count == 0


def test_live_remap_when_artifact_present() -> None:
    path = historical_live_llm_pilot_path()
    report = evaluate_ground_truth_expansion(path)
    assert len(report.live_rows) == 14
    assert report.frozen_true_positive_count == 0
    assert report.newly_resolved_positive_count >= 1
    assert any(row.bucket == "newly_resolved_positive" for row in report.live_rows)
    assert any("fault injection" in row.title.lower() and row.bucket == "newly_evaluable_negative" for row in report.live_rows)


def test_frozen_prior_tasks_and_gateway() -> None:
    assert evaluate_tropic_ai_impact().passed is True
    assert evaluate_tropic_ai_grounded_impact().passed is True
    assert evaluate_unified_research_benchmark().passed is True
    assert evaluate_ground_truth_catalog().passed is True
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
