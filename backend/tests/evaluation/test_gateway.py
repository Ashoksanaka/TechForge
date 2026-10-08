from app.evaluation import evaluate_gateway, evaluate_model
from app.evaluation.gateway import mock_gateway_provider
from app.evaluation.scenarios import GATEWAY_CONCEPTS, load_gateway_model
from app.ai.reasoning import run_ai_analysis


def test_gateway_evaluation_with_mock() -> None:
    model = load_gateway_model()
    baseline = (len(model.threats), len(model.attack_trees), len(model.security_tests), len(model.attack_surfaces))
    provider = mock_gateway_provider(model)
    ai = run_ai_analysis(model, provider)
    report = evaluate_model(model, ai, GATEWAY_CONCEPTS)
    assert (len(model.threats), len(model.attack_trees), len(model.security_tests), len(model.attack_surfaces)) == baseline
    assert baseline[0] == 58
    assert baseline[1] == 58
    assert baseline[2] == 117
    assert baseline[3] == 15
    assert report.accepted_ai_threat_count == 1
    assert report.duplicate_ai_threat_count == 0
    assert report.ai_additive_candidate_count >= 1
    assert report.concept_coverage is not None
    assert 0.0 < report.concept_coverage < 1.0
    assert report.ai_output_status == "evaluated"
    assert report.provider_available is True
    via_api = evaluate_gateway()
    assert via_api.accepted_ai_threat_count == 1
    assert via_api.ai_additive_candidate_count >= 1
