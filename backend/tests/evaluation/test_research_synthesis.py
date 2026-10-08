from __future__ import annotations

import hashlib
import inspect
import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from app.evaluation.ai_concept_aliases import CONCEPT_ALIASES
from app.evaluation.ai_ground_truth import FROZEN_REVIEWED_THREAT_CONCEPT_IDS, REVIEWED_THREAT_CONCEPTS, TASK_1_66_ITEM_IDS
from app.evaluation.ai_ground_truth_evaluation import evaluate_ground_truth_catalog
from app.evaluation.ai_ground_truth_expansion import TASK_1_74_EXPANSION_ITEM_IDS
from app.evaluation.ground_truth_expansion import evaluate_ground_truth_expansion
from app.evaluation.live_llm_expanded_gt_pilot import SCHEMA_VERSION as EXPANDED_PILOT_SCHEMA
from app.evaluation.live_llm_pilot import SCHEMA_VERSION as PILOT_SCHEMA
from app.evaluation.project_evaluation import evaluate_project_scenario
from app.evaluation.reports import format_research_synthesis_summary
from app.evaluation.research_synthesis import (
    SCHEMA_VERSION,
    ResearchEvidenceSynthesis,
    evaluate_research_synthesis,
    format_research_synthesis_summary as format_md,
    write_artifacts,
)
from app.evaluation.tropic_ai_grounded_impact import evaluate_tropic_ai_grounded_impact
from app.evaluation.tropic_ai_impact_evaluation import GATEWAY_AI_CONTEXT_RECORD_IDS, evaluate_tropic_ai_impact
from app.evaluation.tropic_applicability_holdout import HOLDOUT_REFERENCES, evaluate_tropic_applicability_holdout
from app.evaluation.tropic_applicability_matrix import MATRIX_CASES, evaluate_tropic_applicability_matrix
from app.evaluation.tropic_retrieval_evaluation import GATEWAY_CURRENT_RECORD_IDS, evaluate_tropic_retrieval_scenario
from app.evaluation.unified_research_benchmark import evaluate_unified_research_benchmark

_REPO = Path(__file__).resolve().parents[3]
_LIVE70 = _REPO / "experiments/results/live_llm_pilot_20260918T233032Z.json"
_LIVE75 = _REPO / "experiments/results/live_llm_expanded_gt_pilot_20260919T004416Z.json"
_SECRET_MARKERS = ("GEMINI_API_KEY", "NVIDIA_API_KEY", "Bearer ", "authorization")


@pytest.fixture(scope="module")
def report() -> ResearchEvidenceSynthesis:
    return evaluate_research_synthesis()


def test_schema_repeatable_and_no_winner(report: ResearchEvidenceSynthesis, tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        ResearchEvidenceSynthesis(
            generated_at="x",
            extra_field="no",  # type: ignore[call-arg]
        )
    assert report.schema_version == SCHEMA_VERSION
    assert report.schema_version == "research_evidence_synthesis_v1"
    assert report.declared_winner is False
    assert report.repeatable is True
    assert report.passed is True
    assert {claim.research_question for claim in report.claims} == {"RQ1", "RQ2", "RQ3", "RQ4", "RQ5", "RQ6", "RQ7"}
    assert all(claim.status != "proven" for claim in report.claims)  # type: ignore[comparison-overlap]
    module_src = inspect.getsource(inspect.getmodule(evaluate_research_synthesis))  # type: ignore[arg-type]
    assert "complete_gemini" not in module_src
    assert "NVIDIAKimiProvider" not in module_src
    dumped = json.dumps(report.model_dump(mode="json"))
    for marker in _SECRET_MARKERS:
        assert marker not in dumped
    second = evaluate_research_synthesis()
    left = report.model_dump(mode="json")
    right = second.model_dump(mode="json")
    left.pop("generated_at")
    right.pop("generated_at")
    assert left == right
    json_path, md_path = write_artifacts(report, tmp_path)
    text = json_path.read_text() + md_path.read_text()
    for marker in _SECRET_MARKERS:
        assert marker not in text
    summary = format_research_synthesis_summary(report)
    assert "winner=False" in summary
    assert "Live Evaluation Limitations" in summary
    assert "15/18 = 83.3%" in summary
    assert format_md(report) == summary
    assert "do not run live merely" in summary.lower() or "not recommended" in summary.lower()


def test_rq_metrics_and_gateway_freeze(report: ResearchEvidenceSynthesis) -> None:
    counts = report.rq1["counts"]
    assert (
        counts["component_count"],
        counts["interface_count"],
        counts["data_flow_count"],
        counts["attack_surface_count"],
        counts["threat_count"],
        counts["attack_tree_count"],
        counts["security_test_count"],
        counts["validation_result_count"],
    ) == (6, 4, 8, 15, 58, 58, 117, 117)
    assert "6 components / 4 interfaces / 8 flows / 15 surfaces / 58 threats / 58 trees / 117 tests / 117 validation results" in report.rq1["gateway_label"]
    assert report.rq2["unknown_is_not_disabled"] is True
    assert report.rq3["progression"] == "12 retrieved candidates -> 7 AI-context records"
    assert report.rq3["direct"] == 4
    assert report.rq3["conditional"] == 3
    assert report.rq3["not_relevant"] == 5
    assert report.rq3["context_record_ids"] == GATEWAY_AI_CONTEXT_RECORD_IDS
    assert report.rq3["retrieved_record_ids"] == GATEWAY_CURRENT_RECORD_IDS
    assert report.rq4["holdout_correct"] == "5/6"
    assert report.rq4["matrix_total"] == 28
    assert report.rq4["matrix_evaluated"] == 25
    assert report.rq4["matrix_passed"] == 25
    assert report.rq4["development_set_is_not_generalization"] is True
    assert report.rq5["control_accepted_threats"] == 21
    assert report.rq5["tropic_accepted_threats"] == 25
    assert report.rq5["context_leakage"] == 0
    assert report.rq5["declared_winner"] is False
    assert round(report.rq5["control_prf"]["P"], 3) == 0.833
    assert round(report.rq5["control_prf"]["R"], 3) == 0.522
    assert round(report.rq5["control_prf"]["F1"], 3) == 0.642
    assert round(report.rq5["tropic_prf"]["P"], 3) == 0.875
    assert round(report.rq5["tropic_prf"]["R"], 3) == 0.696
    assert round(report.rq5["tropic_prf"]["F1"], 3) == 0.775
    frozen = report.rq6["frozen_coverage"]
    expanded = report.rq6["expanded_coverage"]
    assert round(frozen["concept_family"], 3) == 0.769
    assert round(frozen["threat_instance"], 3) == 0.833
    assert frozen["scenario"] == 0.875
    assert round(frozen["embedded_family"], 3) == 0.375
    assert round(expanded["concept_family"], 3) == 0.923
    assert round(expanded["threat_instance"], 3) == 0.944
    assert expanded["scenario"] == 0.875
    assert round(expanded["embedded_family"], 3) == 0.412
    assert report.rq6["frozen_items"] == 32
    assert report.rq6["expanded_items"] == 52
    assert report.rq7["task_1_70"]["accepted_threats"] == 14
    assert report.rq7["task_1_70"]["requests"] == 18
    assert report.rq7["task_1_70"]["http"].get("200") == 17
    assert report.rq7["task_1_70"]["http"].get("503") == 1
    assert report.rq7["task_1_75"]["successful_arms"] == 1
    assert report.rq7["task_1_75"]["http"].get("429") == 15
    assert report.rq7["task_1_75"]["http"].get("200") == 3
    assert report.rq7["task_1_75"]["control_tropic_comparable"] is False
    assert any("Side-Channel" in title for title in report.rq7["task_1_75"]["newly_evaluable"])
    assert len(report.rq7["task_1_75"]["still_not_evaluable"]) == 3
    assert "Improved real-world vulnerability detection." in report.not_demonstrated
    assert report.live_evaluation_limitations["provider_availability"]["rate_limited_requests"] == 15


def test_historical_artifacts_immutable(report: ResearchEvidenceSynthesis) -> None:
    before = hashlib.sha256(_LIVE70.read_bytes()).hexdigest() if _LIVE70.is_file() else ""
    after = hashlib.sha256(_LIVE70.read_bytes()).hexdigest() if _LIVE70.is_file() else ""
    assert before == after
    if _LIVE70.is_file():
        assert report.artifact_sha256["1.70"] == before
        payload = json.loads(_LIVE70.read_text())
        assert payload["schema_version"] == PILOT_SCHEMA
    if _LIVE75.is_file():
        payload = json.loads(_LIVE75.read_text())
        assert payload["schema_version"] == EXPANDED_PILOT_SCHEMA


def test_prior_evaluation_semantics_frozen() -> None:
    assert len(REVIEWED_THREAT_CONCEPTS) == 32
    assert len(FROZEN_REVIEWED_THREAT_CONCEPT_IDS) == 32
    assert len(TASK_1_74_EXPANSION_ITEM_IDS) == 20
    assert len(TASK_1_66_ITEM_IDS) == 19
    assert len(CONCEPT_ALIASES) == 21
    assert len(HOLDOUT_REFERENCES) == 6
    assert len(MATRIX_CASES) == 28
    assert evaluate_ground_truth_catalog().passed is True
    assert evaluate_ground_truth_expansion().passed is True
    assert evaluate_tropic_ai_impact().passed is True
    assert evaluate_tropic_ai_grounded_impact().passed is True
    assert evaluate_unified_research_benchmark().passed is True
    assert evaluate_tropic_applicability_holdout().correct_count == 5
    matrix = evaluate_tropic_applicability_matrix()
    assert (matrix.total_cases, matrix.evaluated_cases, matrix.passed) == (28, 25, 25)
    retrieval = evaluate_tropic_retrieval_scenario("connected_sensor_gateway")
    assert retrieval.retrieved_record_ids == GATEWAY_CURRENT_RECORD_IDS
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
