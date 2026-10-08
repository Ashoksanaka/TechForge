from __future__ import annotations

import inspect

import pytest
from pydantic import ValidationError

from app.evaluation.ai_concept_aliases import CONCEPT_ALIASES
from app.evaluation.ai_ground_truth import REVIEWED_THREAT_CONCEPTS, TASK_1_66_ITEM_IDS
from app.evaluation.ai_ground_truth_evaluation import evaluate_ground_truth_catalog, match_reference
from app.evaluation.ground_truth_coverage import (
    SCHEMA_VERSION,
    GroundTruthCoverageReport,
    evaluate_ground_truth_coverage,
    format_ground_truth_coverage_summary,
)
from app.evaluation.project_evaluation import evaluate_project_scenario
from app.evaluation.tropic_ai_grounded_impact import evaluate_tropic_ai_grounded_impact
from app.evaluation.tropic_ai_impact_evaluation import evaluate_tropic_ai_impact
from app.evaluation.unified_research_benchmark import evaluate_unified_research_benchmark


def test_schema_and_offline_module() -> None:
    with pytest.raises(ValidationError):
        GroundTruthCoverageReport(  # type: ignore[call-arg]
            family_count=0,
            covered_family_count=0,
            partially_covered_family_count=0,
            uncovered_family_count=0,
            not_evaluated_family_count=0,
            concept_family_coverage=None,
            threat_instance_coverage=None,
            scenario_coverage=None,
            embedded_concept_coverage=None,
            aggregate={
                "deterministic_threat_count": 0,
                "represented_threat_count": 0,
                "reviewed_positive_count": 0,
                "tropic_catalog_count": 0,
                "live_proposal_count": 0,
            },
            extra_field="no",
        )
        source = inspect.getsource(inspect.getmodule(evaluate_ground_truth_coverage)).lower()
        assert SCHEMA_VERSION == "ground_truth_coverage_v1"
        assert "httpx" not in source
        assert "complete_gemini" not in source
        assert "from app.evaluation.ai_ground_truth_evaluation import match_reference" not in source


def test_coverage_is_repeatable_and_does_not_invent_gt() -> None:
    report = evaluate_ground_truth_coverage()
    again = evaluate_ground_truth_coverage()
    assert report.repeatable is True
    assert report.passed is True
    assert report.model_dump(mode="json") == again.model_dump(mode="json")
    assert report.aggregate.reviewed_positive_count == sum(
        1 for item in REVIEWED_THREAT_CONCEPTS if item.review_category == "reviewed_positive"
    )
    by_name = {item.family: item for item in report.families}
    assert by_name["jtag_debug"].coverage_status == "covered"
    assert by_name["uart_console"].coverage_status == "covered"
    assert by_name["spi_i2c_peripheral"].coverage_status == "covered"
    assert by_name["denial_of_service"].coverage_status == "uncovered"
    assert by_name["fault_injection"].coverage_status in {"uncovered", "partially_covered"}
    assert by_name["fault_injection"].coverage_status != "covered"
    assert report.expected_embedded_questions["jtag"] == "covered"
    assert report.expected_embedded_questions["denial_of_service"] == "uncovered"
    summary = format_ground_truth_coverage_summary(report)
    assert "not a winner" in summary.lower()
    assert "TROPIC improved" not in summary


def test_live_mapping_optional_and_does_not_reclassify() -> None:
    report = evaluate_ground_truth_coverage()
    if report.live_proposals:
        assert len(report.live_proposals) == 14
        assert all(item.strict_classification == "not_evaluable" for item in report.live_proposals)
        assert {item.coverage_class for item in report.live_proposals} <= {
            "reviewed_concept",
            "reviewed_alias",
            "uncovered_concept",
            "framework_mismatch",
            "target_or_surface_mismatch",
        }
        jtag = next(item for item in report.live_proposals if "via JTAG interface" in item.title)
        assert jtag.coverage_class == "framework_mismatch"
        fi = next(item for item in report.live_proposals if "reactivation" in item.title.lower())
        assert fi.concept_family == "fault_injection"
        assert fi.coverage_class == "uncovered_concept"


def test_frozen_prior_tasks_and_gateway() -> None:
    assert len(REVIEWED_THREAT_CONCEPTS) == 32
    assert len(TASK_1_66_ITEM_IDS) == 19
    assert len(CONCEPT_ALIASES) == 21
    inspect.getsource(match_reference)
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
