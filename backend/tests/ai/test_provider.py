from app.ai.client import NVIDIAConfig, parse_json_content
from app.ai.provider import MockLLMProvider, NVIDIAKimiProvider
from app.ai.schemas import TaskKind


def test_nvidia_config_from_env(monkeypatch) -> None:
    monkeypatch.setenv("NVIDIA_API_KEY", "secret-key")
    monkeypatch.setenv("NVIDIA_MODEL", "moonshotai/kimi-k3")
    monkeypatch.setenv("NVIDIA_BASE_URL", "https://integrate.api.nvidia.com/v1/")
    monkeypatch.setenv("NVIDIA_REASONING_EFFORT", "high")
    cfg = NVIDIAConfig.from_env()
    assert cfg.api_key == "secret-key"
    assert cfg.model == "moonshotai/kimi-k3"
    assert cfg.base_url == "https://integrate.api.nvidia.com/v1"
    assert cfg.reasoning_effort == "high"


def test_missing_api_key_does_not_call_network(monkeypatch) -> None:
    monkeypatch.delenv("NVIDIA_API_KEY", raising=False)
    provider = NVIDIAKimiProvider(NVIDIAConfig.from_env())
    result = provider.generate_structured("sys", "user", "threats")
    assert result.ok is False
    assert result.error_code == "provider_unavailable"
    assert "secret" not in (result.error_message or "").lower()


def test_mock_provider_and_invalid_json() -> None:
    mock = MockLLMProvider({"threats": {"proposals": [{"title": "ok"}]}})
    ok = mock.generate_structured("s", "u", "threats")
    assert ok.ok is True
    assert ok.provider == "mock"
    bad = MockLLMProvider({"threats": "{not-json"})
    failed = bad.generate_structured("s", "u", "threats")
    assert failed.ok is False
    assert failed.error_code == "invalid_json"
    assert parse_json_content('{"proposals": []}') == {"proposals": []}
    assert parse_json_content("not json") is None


def test_provider_protocol_is_swapable() -> None:
    provider = MockLLMProvider()
    assert hasattr(provider, "generate_structured")
    result = provider.generate_structured("s", "u", "tests")
    assert result.data == {"proposals": []}
    _kind: TaskKind = "paths"
    assert _kind == "paths"
