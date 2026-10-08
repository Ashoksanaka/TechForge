from __future__ import annotations

from app.evaluation.project_ai_evaluation import evaluate_project_ai_mock
from app.evaluation.tropic_ai_evaluation import evaluate_tropic_ai_mock
from app.evaluation.project_evaluation import evaluate_project_scenario, list_project_eval_cases


def test_baseline_ai_condition_still_passes() -> None:
    report = evaluate_project_ai_mock()
    assert report.passed


def test_tropic_augmented_ai_condition() -> None:
    report = evaluate_tropic_ai_mock()
    assert report.passed
    assert report.records_retrieved > 0
    assert report.records_retrieved <= 12
    assert report.invented_entities_rejected
    assert report.unknown_violations_rejected
    assert report.deterministic_counts_match
    assert report.proposals_separate
    assert report.provider_failed_status == "provider_failed"
    blob = report.model_dump_json().lower()
    assert "accurac" not in blob
    assert "exploitability" not in blob


def test_project_evaluation_cases_still_pass() -> None:
    for case_id in list_project_eval_cases():
        assert evaluate_project_scenario(case_id).passed
