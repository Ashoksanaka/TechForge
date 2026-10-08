from app.ai.provider import MockLLMProvider
from app.evaluation.gemini_run import gemini_experiment_config, paced_gemini_provider, run_gemini_evaluation
from app.evaluation.pacing import PacedLLMProvider


def test_gemini_experiment_config_covers_eight_scenarios() -> None:
    config = gemini_experiment_config()
    assert config.provider == "gemini"
    assert config.repeat_count == 1
    assert len(config.scenario_ids) == 8
    assert "connected_sensor_gateway" in config.scenario_ids


def test_paced_gemini_provider_wraps_inner() -> None:
    inner = MockLLMProvider()
    wrapped = paced_gemini_provider(inner)
    assert isinstance(wrapped, PacedLLMProvider)
    assert wrapped.inner is inner


def test_run_gemini_evaluation_with_mock_does_not_retry(monkeypatch) -> None:
    monkeypatch.setenv("LLM_REQUEST_INTERVAL_SECONDS", "0")
    inner = MockLLMProvider()
    payload = run_gemini_evaluation(PacedLLMProvider(inner, interval=0.0))
    assert payload["attempted"] == 8
    assert payload["config"]["provider"] == "gemini"
    assert payload["config"]["request_interval_seconds"] == 0.0
    assert len(inner.calls) == 8 * 3
    assert all(item.get("gemini_call_ok") for item in payload["scenarios"])
    assert "kimi_call_ok" not in payload["scenarios"][0]
