from app.ai.schemas import AIAnalysisResult, AIProvenance, utc_now
from app.evaluation.evaluator import evaluate_model
from app.evaluation.reports import format_summary, report_to_json
from tests.ai.conftest import sample_model


def test_report_json_and_summary() -> None:
    report = evaluate_model(
        sample_model(),
        AIAnalysisResult(
            provenance=AIProvenance(
                provider="mock",
                model="mock",
                prompt_version="v1",
                reasoning_effort="high",
                timestamp=utc_now(),
            )
        ),
        expected_concepts=[("mqtt", "spoof")],
    )
    payload = report_to_json(report)
    assert '"baseline_threat_count"' in payload
    summary = format_summary(report)
    assert "additive-candidate proxy" in summary
    assert "AI-unique additive-candidate proxy" in summary
    assert "ai_output_status=empty_proposals" in summary
    assert "n/a" in summary
    assert report.concept_coverage == 0.0
