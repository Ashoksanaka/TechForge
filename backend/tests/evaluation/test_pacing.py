from app.ai.provider import MockLLMProvider, StructuredGeneration
from app.evaluation.pacing import (
    DEFAULT_REQUEST_INTERVAL_SECONDS,
    INTERVAL_ENV,
    PacedLLMProvider,
    request_interval_seconds,
)


def test_request_interval_from_env(monkeypatch) -> None:
    monkeypatch.delenv(INTERVAL_ENV, raising=False)
    assert request_interval_seconds() == DEFAULT_REQUEST_INTERVAL_SECONDS
    monkeypatch.setenv(INTERVAL_ENV, "")
    assert request_interval_seconds() == DEFAULT_REQUEST_INTERVAL_SECONDS
    monkeypatch.setenv(INTERVAL_ENV, "not-a-number")
    assert request_interval_seconds() == DEFAULT_REQUEST_INTERVAL_SECONDS
    monkeypatch.setenv(INTERVAL_ENV, "-1")
    assert request_interval_seconds() == DEFAULT_REQUEST_INTERVAL_SECONDS
    monkeypatch.setenv(INTERVAL_ENV, "0")
    assert request_interval_seconds() == 0.0
    monkeypatch.setenv(INTERVAL_ENV, "5")
    assert request_interval_seconds() == 5.0


def test_paced_provider_sleeps_between_requests_not_before_first() -> None:
    inner = MockLLMProvider()
    sleeps: list[float] = []
    now = {"t": 0.0}

    def clock() -> float:
        return now["t"]

    def sleeper(seconds: float) -> None:
        sleeps.append(seconds)
        now["t"] += seconds

    paced = PacedLLMProvider(inner, interval=10.0, sleeper=sleeper, clock=clock)
    paced.generate_structured("s", "u", "threats")
    assert sleeps == []
    paced.generate_structured("s", "u", "paths")
    paced.generate_structured("s", "u", "tests")
    assert sleeps == [10.0, 10.0]
    assert inner.calls == [("threats", "u"), ("paths", "u"), ("tests", "u")]


def test_paced_provider_skips_sleep_when_interval_elapsed() -> None:
    inner = MockLLMProvider()
    sleeps: list[float] = []
    now = {"t": 0.0}

    def clock() -> float:
        return now["t"]

    def sleeper(seconds: float) -> None:
        sleeps.append(seconds)
        now["t"] += seconds

    paced = PacedLLMProvider(inner, interval=10.0, sleeper=sleeper, clock=clock)
    paced.generate_structured("s", "u", "threats")
    now["t"] += 11.0
    paced.generate_structured("s", "u", "paths")
    assert sleeps == []


def test_paced_provider_interval_zero_never_sleeps() -> None:
    inner = MockLLMProvider()
    sleeps: list[float] = []
    paced = PacedLLMProvider(inner, interval=0.0, sleeper=sleeps.append, clock=lambda: 0.0)
    paced.generate_structured("s", "u", "threats")
    paced.generate_structured("s", "u", "paths")
    paced.generate_structured("s", "u", "tests")
    assert sleeps == []


def test_paced_provider_passes_through_failures() -> None:
    failed = StructuredGeneration(ok=False, error_code="http_error", error_message="HTTP 429", provider="gemini")
    inner = MockLLMProvider({"threats": failed})
    paced = PacedLLMProvider(inner, interval=10.0, sleeper=lambda _s: None, clock=lambda: 0.0)
    result = paced.generate_structured("s", "u", "threats")
    assert result.ok is False
    assert result.error_code == "http_error"
    assert result.error_message == "HTTP 429"
