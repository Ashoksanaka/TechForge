from app.ai.provider import MockLLMProvider, StructuredGeneration
from app.ai.reasoning import run_ai_analysis
from app.evaluation.dataset import build_baseline, load_scenario
from app.evaluation.evaluator import evaluate_model
from app.evaluation.experiment import ExperimentConfig, ExperimentResult, run_experiment, run_experiments


def test_mock_experiment_and_serialization() -> None:
    result = run_experiment("connected_sensor_gateway")
    assert result.scenario_id == "connected_sensor_gateway"
    assert result.provider == "mock"
    assert result.deterministic_metrics.threat_count == 58
    assert result.deterministic_metrics.attack_tree_count == 58
    assert result.deterministic_metrics.security_test_count == 117
    dumped = result.model_dump(mode="json")
    assert dumped["scenario_id"] == "connected_sensor_gateway"
    model = build_baseline("connected_sensor_gateway")
    spec = load_scenario("connected_sensor_gateway")
    from app.evaluation.dataset.mocks import mock_provider_for

    ai = run_ai_analysis(model, mock_provider_for("connected_sensor_gateway", model))
    report = evaluate_model(model, ai, spec.expected_concepts)
    assert result.ai_metrics.accepted_ai_proposals == (
        report.accepted_ai_threat_count + report.accepted_ai_attack_path_count + report.accepted_ai_test_count
    )
    assert result.evaluation_report.ai_additive_value_rate == report.ai_additive_value_rate


def test_mock_repeats_are_identical() -> None:
    config = ExperimentConfig(scenario_ids=["firmware_update"], provider="mock", repeat_count=2)
    results = run_experiments(config)
    assert len(results) == 2
    a, b = results
    assert a.deterministic_metrics.threat_ids == b.deterministic_metrics.threat_ids
    assert a.ai_metrics.accepted_ai_proposals == b.ai_metrics.accepted_ai_proposals
    assert a.evaluation_report.model_dump()["accepted_ai_threat_count"] == b.evaluation_report.model_dump()[
        "accepted_ai_threat_count"
    ]


def test_provider_unavailable_still_returns_result() -> None:
    model = build_baseline("http_service")
    provider = MockLLMProvider(
        {
            "threats": StructuredGeneration(
                ok=False, error_code="provider_unavailable", error_message="NVIDIA_API_KEY is not set.", provider="nvidia", model="x"
            ),
            "paths": StructuredGeneration(
                ok=False, error_code="provider_unavailable", error_message="NVIDIA_API_KEY is not set.", provider="nvidia", model="x"
            ),
            "tests": StructuredGeneration(
                ok=False, error_code="provider_unavailable", error_message="NVIDIA_API_KEY is not set.", provider="nvidia", model="x"
            ),
        }
    )
    result = run_experiment("http_service", provider, provider_name="nvidia")
    assert result.evaluation_report.provider_available is False
    assert result.ai_metrics.accepted_ai_proposals == 0
    assert result.evaluation_report.ai_output_status == "provider_failed"
    assert result.ai_metrics.ai_output_status == "provider_failed"
    assert result.ai_metrics.concept_coverage is None
    assert result.ai_metrics.ai_additive_value_rate is None


def test_unknown_properties_experiment_flags_semantics() -> None:
    result = run_experiment("unknown_security_properties")
    assert result.evaluation_report.unknown_semantics_violation_count >= 1


def test_all_mock_experiments_run() -> None:
    config = ExperimentConfig(
        scenario_ids=[
            "connected_sensor_gateway",
            "http_service",
            "https_service",
            "firmware_update",
            "debug_interfaces",
            "peripheral_gateway",
            "privileged_service",
            "unknown_security_properties",
        ]
    )
    results = run_experiments(config)
    assert len(results) == 8
    assert all(isinstance(item, ExperimentResult) for item in results)
    assert all(item.deterministic_metrics.threat_count >= 0 for item in results)


def test_run_scenario_stamps_scenario_id_on_rejected_proposals() -> None:
    from app.evaluation.dataset.mocks import mock_provider_for
    from app.evaluation.kimi_run import kimi_experiment_config, run_scenario

    model = build_baseline("unknown_security_properties")
    provider = mock_provider_for("unknown_security_properties", model)
    dumped = run_scenario("unknown_security_properties", provider, kimi_experiment_config())
    rejected = dumped["ai_analysis"]["rejected_proposals"]
    assert rejected
    assert all(item["scenario_id"] == "unknown_security_properties" for item in rejected)
    assert dumped["errors"]
    assert dumped["errors"][0]["code"]
    assert dumped["ai_analysis"]["threat_proposals"]
