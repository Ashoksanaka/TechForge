from __future__ import annotations

import hashlib
import inspect
import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from app.ai.provider import StructuredGeneration
from app.evaluation.ai_concept_aliases import CONCEPT_ALIASES
from app.evaluation.ai_ground_truth import FROZEN_REVIEWED_THREAT_CONCEPT_IDS, REVIEWED_THREAT_CONCEPTS, TASK_1_66_ITEM_IDS
from app.evaluation.ai_ground_truth_expansion import TASK_1_74_EXPANSION_ITEM_IDS
from app.evaluation.gemini_availability import (
    INTERVALS_SECONDS,
    REQUESTS_PER_INTERVAL,
    SCHEMA_VERSION,
    AvailabilityRequestRecord,
    GeminiAvailabilityReport,
    build_request_matrix,
    classify_error,
    classify_provider_status,
    evaluate_from_records,
    format_availability_summary,
    recommendation_for,
    run_gemini_availability,
    summarize_interval,
    write_artifacts,
)
from app.evaluation.reports import format_availability_summary as format_report_hook

_REPO = Path(__file__).resolve().parents[3]
_LIVE70 = _REPO / "experiments/results/live_llm_pilot_20260918T233032Z.json"
_LIVE75 = _REPO / "experiments/results/live_llm_expanded_gt_pilot_20260919T004416Z.json"
_SECRET_MARKERS = ("GEMINI_API_KEY", "NVIDIA_API_KEY", "Bearer ", "authorization", "x-goog-api-key")


class _Stub:
    def __init__(self, results: list[StructuredGeneration]) -> None:
        self.results = list(results)
        self.calls = 0

    def generate_structured(self, system: str, user: str, task: str) -> StructuredGeneration:
        self.calls += 1
        if not self.results:
            raise AssertionError("unexpected extra provider call")
        return self.results.pop(0)


def _ok(elapsed: int = 40) -> StructuredGeneration:
    return StructuredGeneration(ok=True, data={"ok": True}, provider="gemini", model="gemini-3.5-flash", http_status=200, elapsed_ms=elapsed)


def _fail(status: int, code: str, elapsed: int = 20) -> StructuredGeneration:
    return StructuredGeneration(
        ok=False,
        error_code=code,
        error_message=f"Gemini API returned HTTP {status}.",
        provider="gemini",
        model="gemini-3.5-flash",
        http_status=status,
        elapsed_ms=elapsed,
    )


def _record(**kwargs: object) -> AvailabilityRequestRecord:
    payload = {
        "request_index": 0,
        "phase": "interval",
        "interval_seconds": 10.0,
        "timestamp": "2026-09-19T00:00:00+00:00",
        "provider": "gemini",
        "model": "gemini-3.5-flash",
        "success": True,
        "error_class": "success",
        "http_status": 200,
        "elapsed_ms": 50,
    }
    payload.update(kwargs)
    return AvailabilityRequestRecord.model_validate(payload)


def test_matrix_and_no_pipeline_imports() -> None:
    specs = build_request_matrix()
    assert specs[0].phase == "cold_start"
    assert specs[0].request_index == 0
    assert len(specs) == 1 + len(INTERVALS_SECONDS) * REQUESTS_PER_INTERVAL
    assert len(specs) == 16
    assert INTERVALS_SECONDS == (0.0, 5.0, 10.0, 20.0, 30.0)
    assert REQUESTS_PER_INTERVAL == 3
    assert [item.interval_seconds for item in specs[1:]].count(10.0) == 3
    source = Path(__file__).resolve().parents[2] / "app/evaluation/gemini_availability.py"
    text = source.read_text()
    for forbidden in (
        "analyze_project",
        "evaluate_threat_proposals",
        "REVIEWED_THREAT_CONCEPTS",
        "retrieve_tropic",
        "MockLLMProvider",
        "complete_gemini",
    ):
        assert forbidden not in text
    assert "retry" not in text.lower() or "no retries" in text.lower() or "Do not retry" in text or "not retry" in inspect.getsource(run_gemini_availability).lower()


def test_error_classification_is_telemetry_not_quality() -> None:
    assert classify_error(None, None, 200, True) == "success"
    assert classify_error("http_error", "HTTP 429", 429, False) == "rate_limited"
    assert classify_error("http_error", "HTTP 503", 503, False) == "model_unavailable"
    assert classify_error("timeout", "timed out", None, False) == "timeout"
    assert classify_error("authentication_error", "auth", 401, False) == "authentication_failed"
    assert classify_error("http_error", "HTTP 400", 400, False) == "invalid_request"
    assert classify_error("http_error", "failed", None, False) == "transport_error"
    limited = [_record(success=False, error_class="rate_limited", http_status=429, elapsed_ms=10) for _ in range(6)]
    assert classify_provider_status(limited) == "rate_limited"
    assert recommendation_for("rate_limited", True) == "provider_still_unstable"
    mixed = [_record(success=True, error_class="success")] + limited[:2]
    assert classify_provider_status(mixed) == "intermittently_available"
    ok = [_record(success=True, error_class="success", http_status=200) for _ in range(4)]
    assert classify_provider_status(ok) == "available"
    assert recommendation_for("available", True) == "ready_for_live_quality_experiment"
    assert recommendation_for("inconclusive", True) == "insufficient_evidence"
    assert recommendation_for("available", False) == "provider_configuration_problem"


def test_latency_aggregation_repeatable() -> None:
    rows = [
        _record(elapsed_ms=30, success=True, error_class="success"),
        _record(elapsed_ms=10, success=True, error_class="success"),
        _record(elapsed_ms=50, success=True, error_class="success"),
        _record(success=False, error_class="rate_limited", http_status=429, elapsed_ms=5),
    ]
    first = summarize_interval(rows, 10.0)
    second = summarize_interval(rows, 10.0)
    assert first.model_dump() == second.model_dump()
    assert first.successes == 3
    assert first.count_429 == 1
    assert first.latency_ms_median == 30
    assert first.latency_ms_min == 10
    assert first.latency_ms_max == 50
    report = evaluate_from_records(
        rows,
        model="gemini-3.5-flash",
        key_configured=True,
        endpoint_hostname="generativelanguage.googleapis.com",
        configured_timeout_s=60.0,
        configured_pacing_interval_s=None,
        stopped_persistent_429=False,
    )
    assert evaluate_from_records(
        rows,
        model="gemini-3.5-flash",
        key_configured=True,
        endpoint_hostname="generativelanguage.googleapis.com",
        configured_timeout_s=60.0,
        configured_pacing_interval_s=None,
        stopped_persistent_429=False,
    ).model_dump(exclude={"historical_comparison"}) == report.model_dump(exclude={"historical_comparison"})
    assert report.declared_winner is False
    assert "precision" not in format_availability_summary(report).lower()
    assert "recall" not in format_availability_summary(report).lower()
    assert format_report_hook(report).startswith("# Gemini availability")


def test_stub_run_no_retries_and_persistent_429_stop(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        GeminiAvailabilityReport(
            experiment_status="completed",
            model="x",
            key_configured=True,
            provider_status="available",
            recommendation="insufficient_evidence",
            extra_field="no",  # type: ignore[call-arg]
        )
    sleeps: list[float] = []
    stub = _Stub([_fail(429, "http_error")] * 20)
    report = run_gemini_availability(stub, sleeper=sleeps.append)
    assert report.schema_version == SCHEMA_VERSION
    assert report.schema_version == "gemini_availability_eval_v1"
    assert stub.calls == 1 + 3
    assert report.stopped_persistent_429 is True
    assert report.provider_status == "rate_limited"
    assert report.recommendation == "provider_still_unstable"
    assert all(item.skipped for item in report.requests if item.request_index >= 4)
    dumped = json.dumps(report.model_dump(mode="json"))
    for marker in _SECRET_MARKERS:
        assert marker not in dumped
    json_path, md_path = write_artifacts(report, tmp_path)
    text = json_path.read_text() + md_path.read_text()
    for marker in _SECRET_MARKERS:
        assert marker not in text
    assert "winner=False" in md_path.read_text()

    ok_stub = _Stub([_ok(i * 10 + 5) for i in range(16)])
    ok_report = run_gemini_availability(ok_stub, sleeper=lambda _: None)
    assert ok_stub.calls == 16
    assert ok_report.successful_requests == 16
    assert ok_report.provider_status == "available"
    assert ok_report.cold_start is not None
    assert ok_report.cold_start.success is True
    assert ok_report.intervals[0].requests == 3


def test_historical_artifacts_read_only_and_gt_frozen() -> None:
    before70 = hashlib.sha256(_LIVE70.read_bytes()).hexdigest() if _LIVE70.is_file() else ""
    before75 = hashlib.sha256(_LIVE75.read_bytes()).hexdigest() if _LIVE75.is_file() else ""
    report = evaluate_from_records(
        [_record()],
        model="gemini-3.5-flash",
        key_configured=True,
        endpoint_hostname="generativelanguage.googleapis.com",
        configured_timeout_s=60.0,
        configured_pacing_interval_s=None,
        stopped_persistent_429=False,
    )
    hist = report.historical_comparison
    assert hist["task_1_70"]["requests"] == 18
    assert hist["task_1_75"]["requests"] == 18
    if _LIVE70.is_file():
        assert hist["task_1_70"]["http"].get("200") == 17
        assert hist["task_1_70"]["http"].get("503") == 1
        assert hashlib.sha256(_LIVE70.read_bytes()).hexdigest() == before70
    if _LIVE75.is_file():
        assert hist["task_1_75"]["http"].get("429") == 15
        assert hashlib.sha256(_LIVE75.read_bytes()).hexdigest() == before75
    assert len(REVIEWED_THREAT_CONCEPTS) == 32
    assert len(FROZEN_REVIEWED_THREAT_CONCEPT_IDS) == 32
    assert len(TASK_1_74_EXPANSION_ITEM_IDS) == 20
    assert len(TASK_1_66_ITEM_IDS) == 19
    assert len(CONCEPT_ALIASES) == 21
