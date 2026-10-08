import json

import httpx

from app.ai.gemini import GeminiConfig
from app.ai.provider import GeminiProvider
from app.ai.reasoning import analyze_threats
from tests.ai.conftest import sample_model, valid_threat_payload


def _config(**overrides) -> GeminiConfig:
    data = {
        "api_key": "test-secret-key",
        "model": "gemini-2.5-flash",
        "base_url": "https://generativelanguage.googleapis.com/v1beta",
        "timeout": 5.0,
    }
    data.update(overrides)
    return GeminiConfig(**data)


def _wrap_text(text: str) -> dict:
    return {"candidates": [{"content": {"parts": [{"text": text}]}}]}


_RealClient = httpx.Client


def _client_for(handler):
    transport = httpx.MockTransport(handler)

    class FakeClient:
        def __init__(self, timeout=None) -> None:
            self._inner = _RealClient(transport=transport, timeout=timeout)

        def __enter__(self):
            return self._inner.__enter__()

        def __exit__(self, *args):
            return self._inner.__exit__(*args)

    return FakeClient


def test_gemini_config_from_env(monkeypatch) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", "env-secret")
    monkeypatch.setenv("GEMINI_MODEL", "gemini-2.5-flash")
    monkeypatch.setenv("GEMINI_BASE_URL", "https://generativelanguage.googleapis.com/v1beta/")
    monkeypatch.setenv("GEMINI_TIMEOUT", "30")
    cfg = GeminiConfig.from_env()
    assert cfg.api_key == "env-secret"
    assert cfg.model == "gemini-2.5-flash"
    assert cfg.base_url == "https://generativelanguage.googleapis.com/v1beta"
    assert cfg.timeout == 30.0


def test_gemini_config_defaults_when_empty(monkeypatch) -> None:
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("GEMINI_MODEL", raising=False)
    monkeypatch.delenv("GEMINI_BASE_URL", raising=False)
    monkeypatch.delenv("GEMINI_TIMEOUT", raising=False)
    cfg = GeminiConfig.from_env()
    assert cfg.api_key is None
    assert cfg.model == "gemini-2.5-flash"
    assert cfg.base_url == "https://generativelanguage.googleapis.com/v1beta"


def test_missing_api_key_does_not_call_network(monkeypatch) -> None:
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    called = {"n": 0}

    def handler(_request: httpx.Request) -> httpx.Response:
        called["n"] += 1
        return httpx.Response(500)

    monkeypatch.setattr("app.ai.gemini.httpx.Client", _client_for(handler))
    provider = GeminiProvider(GeminiConfig.from_env())
    result = provider.generate_structured("sys", "user", "threats")
    assert called["n"] == 0
    assert result.ok is False
    assert result.error_code == "provider_unavailable"
    assert result.provider == "gemini"
    assert "secret" not in (result.error_message or "").lower()
    assert "AIza" not in (result.error_message or "")


def test_successful_structured_response(monkeypatch) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert "key=" not in str(request.url)
        assert request.headers.get("x-goog-api-key") == "test-secret-key"
        body = json.dumps({"proposals": [{"title": "ok"}]})
        return httpx.Response(200, json=_wrap_text(body))

    monkeypatch.setattr("app.ai.gemini.httpx.Client", _client_for(handler))
    result = GeminiProvider(_config()).generate_structured("sys", "user", "threats")
    assert result.ok is True
    assert result.provider == "gemini"
    assert result.data == {"proposals": [{"title": "ok"}]}


def test_malformed_response(monkeypatch) -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=_wrap_text("not-json"))

    monkeypatch.setattr("app.ai.gemini.httpx.Client", _client_for(handler))
    result = GeminiProvider(_config()).generate_structured("sys", "user", "threats")
    assert result.ok is False
    assert result.error_code == "invalid_json"
    assert "test-secret-key" not in (result.error_message or "")


def test_http_error(monkeypatch) -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(429, json={"error": {"message": "rate"}})

    monkeypatch.setattr("app.ai.gemini.httpx.Client", _client_for(handler))
    result = GeminiProvider(_config()).generate_structured("sys", "user", "threats")
    assert result.ok is False
    assert result.error_code == "http_error"
    assert "429" in (result.error_message or "")
    assert "test-secret-key" not in (result.error_message or "")
    assert "x-goog-api-key" not in (result.error_message or "").lower()


def test_timeout(monkeypatch) -> None:
    class BoomClient:
        def __init__(self, timeout=None) -> None:
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args) -> None:
            return None

        def post(self, *args, **kwargs):
            raise httpx.TimeoutException("timed out")

    monkeypatch.setattr("app.ai.gemini.httpx.Client", BoomClient)
    result = GeminiProvider(_config()).generate_structured("sys", "user", "threats")
    assert result.ok is False
    assert result.error_code == "timeout"


def test_analyze_threats_rejects_invalid_evidence(monkeypatch) -> None:
    payload = {"proposals": [valid_threat_payload(evidence_refs=["ev_missing"])]}

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=_wrap_text(json.dumps(payload)))

    monkeypatch.setattr("app.ai.gemini.httpx.Client", _client_for(handler))
    result = analyze_threats(sample_model(), GeminiProvider(_config()))
    assert result.threat_proposals == []
    assert any(err.code == "invalid_evidence" for err in result.errors)
    assert result.provenance.provider == "gemini"


def test_analyze_threats_unknown_semantics(monkeypatch) -> None:
    payload = {"proposals": [valid_threat_payload(description="The MQTT channel is unencrypted.")]}

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=_wrap_text(json.dumps(payload)))

    monkeypatch.setattr("app.ai.gemini.httpx.Client", _client_for(handler))
    result = analyze_threats(sample_model(), GeminiProvider(_config()))
    assert result.threat_proposals == []
    assert any(err.code == "unknown_semantics" for err in result.errors)
