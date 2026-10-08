"""Controlled Gemini provider availability characterization (Task 1.77).

Telemetry only. Not threat-quality evaluation and not a CONTROL vs TROPIC comparison.
Pytest does not call Gemini.
"""

from __future__ import annotations

import hashlib
import json
import re
import statistics
import time
from collections import Counter
from pathlib import Path
from typing import Any, Callable, Literal, Protocol
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field

from app.ai.gemini import GeminiConfig
from app.ai.provider import GeminiProvider, StructuredGeneration
from app.ai.schemas import utc_now

SCHEMA_VERSION = "gemini_availability_eval_v1"
INTERVALS_SECONDS: tuple[float, ...] = (0.0, 5.0, 10.0, 20.0, 30.0)
REQUESTS_PER_INTERVAL = 3
PERSISTENT_429_STREAK = 3
MINIMAL_SYSTEM = 'Reply with a JSON object only: {"ok": true}.'
MINIMAL_USER = "availability_probe"
ErrorClass = Literal[
    "success",
    "rate_limited",
    "model_unavailable",
    "timeout",
    "authentication_failed",
    "invalid_request",
    "other_http_error",
    "transport_error",
]
ProviderStatus = Literal[
    "available",
    "intermittently_available",
    "rate_limited",
    "model_unavailable",
    "authentication_failure",
    "inconclusive",
]
Recommendation = Literal[
    "ready_for_live_quality_experiment",
    "provider_still_unstable",
    "provider_configuration_problem",
    "insufficient_evidence",
]
_HTTP_RE = re.compile(r"HTTP\s+(\d{3})", re.IGNORECASE)
_SECRET_KEYS = {
    "api_key",
    "authorization",
    "nvidia_api_key",
    "gemini_api_key",
    "x_goog_api_key",
    "x-goog-api-key",
}
_SECRET_MARKERS = ("bearer ", "x-goog-api-key", "gemini_api_key", "nvidia_api_key")
_HISTORICAL = {
    "1.70": Path("experiments/results/live_llm_pilot_20260918T233032Z.json"),
    "1.75": Path("experiments/results/live_llm_expanded_gt_pilot_20260919T004416Z.json"),
}
_RECORDED_1_70 = {"requests": 18, "http": {"200": 17, "503": 1}}
_RECORDED_1_75 = {"requests": 18, "http": {"200": 3, "429": 15}}


class ProbeProvider(Protocol):
    def generate_structured(self, system: str, user: str, task: str) -> StructuredGeneration: ...


class RequestSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    request_index: int
    phase: Literal["cold_start", "interval"]
    interval_seconds: float | None = None
    sequence_in_interval: int | None = None


class AvailabilityRequestRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    request_index: int
    phase: Literal["cold_start", "interval"]
    interval_seconds: float | None = None
    sequence_in_interval: int | None = None
    timestamp: str
    provider: str
    model: str
    http_status: int | None = None
    elapsed_ms: int | None = None
    success: bool
    error_class: ErrorClass
    schema_valid: bool = False
    response_token_count: int | None = None
    provider_error_code: str | None = None
    skipped: bool = False
    skip_reason: str = ""


class IntervalSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    interval_seconds: float
    requests: int
    successes: int
    count_429: int
    count_503: int
    other_failures: int
    success_rate: float | None = None
    latency_ms_median: float | None = None
    latency_ms_min: int | None = None
    latency_ms_max: int | None = None


class GeminiAvailabilityReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    experiment_status: Literal["completed", "partially_completed", "configuration_failed", "stopped_persistent_429"]
    provider: str = "gemini"
    model: str
    endpoint_hostname: str | None = None
    configured_timeout_s: float | None = None
    configured_pacing_interval_s: float | None = None
    key_configured: bool
    cold_start: AvailabilityRequestRecord | None = None
    intervals: list[IntervalSummary] = Field(default_factory=list)
    requests: list[AvailabilityRequestRecord] = Field(default_factory=list)
    total_requests: int = 0
    successful_requests: int = 0
    http_status_counts: dict[str, int] = Field(default_factory=dict)
    error_class_counts: dict[str, int] = Field(default_factory=dict)
    availability_rate: float | None = None
    latency_ms_median: float | None = None
    latency_ms_min: int | None = None
    latency_ms_max: int | None = None
    provider_status: ProviderStatus
    recommendation: Recommendation
    historical_comparison: dict[str, Any] = Field(default_factory=dict)
    stopped_persistent_429: bool = False
    declared_winner: bool = False
    notes: list[str] = Field(default_factory=list)


def build_request_matrix() -> list[RequestSpec]:
    specs = [RequestSpec(request_index=0, phase="cold_start")]
    index = 1
    for interval in INTERVALS_SECONDS:
        for seq in range(1, REQUESTS_PER_INTERVAL + 1):
            specs.append(
                RequestSpec(
                    request_index=index,
                    phase="interval",
                    interval_seconds=interval,
                    sequence_in_interval=seq,
                )
            )
            index += 1
    return specs


def classify_error(code: str | None, message: str | None, http_status: int | None, success: bool) -> ErrorClass:
    if success:
        return "success"
    status = http_status
    if status is None and message:
        match = _HTTP_RE.search(message)
        if match:
            status = int(match.group(1))
    if status == 429:
        return "rate_limited"
    if status in {404, 503}:
        return "model_unavailable"
    if status in {401, 403} or code == "authentication_error":
        return "authentication_failed"
    if code == "timeout":
        return "timeout"
    if status in {400, 422} or code in {"invalid_json", "empty_response", "schema_validation_failure"}:
        return "invalid_request"
    if code in {"http_error", "provider_unavailable"} and status is not None:
        return "other_http_error"
    if code in {"http_error", "provider_unavailable"}:
        return "transport_error"
    if status is not None and status >= 400:
        return "other_http_error"
    return "transport_error"


def classify_provider_status(records: list[AvailabilityRequestRecord]) -> ProviderStatus:
    executed = [item for item in records if not item.skipped]
    if not executed:
        return "inconclusive"
    n = len(executed)
    n_ok = sum(1 for item in executed if item.success)
    n_429 = sum(1 for item in executed if item.error_class == "rate_limited")
    n_503 = sum(1 for item in executed if item.error_class == "model_unavailable")
    n_auth = sum(1 for item in executed if item.error_class == "authentication_failed")
    if n_auth * 2 >= n and n_auth > 0:
        return "authentication_failure"
    if n_429 * 2 >= n and n_ok == 0:
        return "rate_limited"
    if n_429 > n_ok and n_429 >= PERSISTENT_429_STREAK:
        return "rate_limited"
    if n_503 * 2 >= n and n_503 > n_ok:
        return "model_unavailable"
    if n_ok == n:
        return "available"
    if n_ok > 0 and n_429 == 0 and (n - n_ok) <= max(1, n // 5):
        return "available"
    if n_ok > 0 and (n - n_ok) > 0:
        return "intermittently_available"
    return "inconclusive"


def recommendation_for(status: ProviderStatus, key_configured: bool) -> Recommendation:
    if not key_configured:
        return "provider_configuration_problem"
    if status == "available":
        return "ready_for_live_quality_experiment"
    if status in {"rate_limited", "intermittently_available"}:
        return "provider_still_unstable"
    if status in {"authentication_failure", "model_unavailable"}:
        return "provider_configuration_problem"
    return "insufficient_evidence"


def _latencies(records: list[AvailabilityRequestRecord]) -> list[int]:
    return [item.elapsed_ms for item in records if item.success and item.elapsed_ms is not None]


def summarize_interval(records: list[AvailabilityRequestRecord], interval: float) -> IntervalSummary:
    subset = [item for item in records if item.phase == "interval" and item.interval_seconds == interval and not item.skipped]
    successes = [item for item in subset if item.success]
    n429 = sum(1 for item in subset if item.http_status == 429 or item.error_class == "rate_limited")
    n503 = sum(1 for item in subset if item.http_status == 503 or item.error_class == "model_unavailable")
    other = len(subset) - len(successes) - n429 - n503
    if other < 0:
        other = max(0, len(subset) - len(successes))
    lats = _latencies(successes)
    return IntervalSummary(
        interval_seconds=interval,
        requests=len(subset),
        successes=len(successes),
        count_429=n429,
        count_503=n503,
        other_failures=max(0, other),
        success_rate=(len(successes) / len(subset)) if subset else None,
        latency_ms_median=statistics.median(lats) if lats else None,
        latency_ms_min=min(lats) if lats else None,
        latency_ms_max=max(lats) if lats else None,
    )


def _sanitize_text(value: str | None) -> str | None:
    if value is None:
        return None
    lowered = value.lower()
    for marker in _SECRET_MARKERS:
        if marker in lowered:
            return "[redacted]"
    return value[:500]


def _sanitize(value: Any) -> Any:
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for key, item in value.items():
            normalized = str(key).lower().replace("-", "_")
            if normalized in _SECRET_KEYS:
                continue
            cleaned[key] = _sanitize(item)
        return cleaned
    if isinstance(value, list):
        return [_sanitize(item) for item in value]
    if isinstance(value, str) and value.lower().startswith("bearer "):
        return "[redacted]"
    return value


def _repo_root() -> Path:
    here = Path(__file__).resolve()
    for parent in here.parents:
        if (parent / "experiments" / "results").is_dir():
            return parent
    return here.parents[2]


def _http_counts_from_pilot(payload: dict[str, Any]) -> Counter[str]:
    counts: Counter[str] = Counter()
    for scenario in payload.get("scenarios") or []:
        for arm_name in ("control", "tropic"):
            arm = scenario.get(arm_name) or {}
            if arm.get("request_results"):
                for rec in arm["request_results"]:
                    counts[str(rec.get("http_status"))] += 1
            else:
                telemetry = payload.get("telemetry") or {}
                return Counter({str(k): int(v) for k, v in (telemetry.get("http_status_counts") or {}).items()})
    return counts


def historical_comparison() -> dict[str, Any]:
    root = _repo_root()
    out: dict[str, Any] = {
        "note": "Historical live-pilot HTTP counts are provider telemetry only. They are not merged with this experiment.",
        "task_1_70": dict(_RECORDED_1_70),
        "task_1_75": dict(_RECORDED_1_75),
        "artifact_sha256": {},
    }
    for key, relative in _HISTORICAL.items():
        path = root / relative
        if not path.is_file():
            out["artifact_sha256"][key] = ""
            out[f"task_{key.replace('.', '_')}"]["source"] = "recorded_constants"
            continue
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        out["artifact_sha256"][key] = digest
        payload = json.loads(path.read_text())
        counts = _http_counts_from_pilot(payload)
        slot = "task_1_70" if key == "1.70" else "task_1_75"
        if counts:
            out[slot] = {
                "requests": sum(counts.values()),
                "http": dict(counts),
                "source": str(relative),
            }
        else:
            out[slot]["source"] = str(relative)
    return out


def _hostname(base_url: str) -> str | None:
    return urlparse(base_url).hostname


def _schema_valid(result: StructuredGeneration) -> bool:
    if not result.ok or not isinstance(result.data, dict):
        return False
    return True


def evaluate_from_records(
    records: list[AvailabilityRequestRecord],
    *,
    model: str,
    key_configured: bool,
    endpoint_hostname: str | None,
    configured_timeout_s: float | None,
    configured_pacing_interval_s: float | None,
    stopped_persistent_429: bool,
    experiment_status: str | None = None,
) -> GeminiAvailabilityReport:
    executed = [item for item in records if not item.skipped]
    successes = [item for item in executed if item.success]
    http_counts = Counter(str(item.http_status) for item in executed if item.http_status is not None)
    class_counts = Counter(item.error_class for item in executed)
    lats = _latencies(executed)
    status = classify_provider_status(records)
    if experiment_status is None:
        if not key_configured:
            experiment_status = "configuration_failed"
        elif stopped_persistent_429:
            experiment_status = "stopped_persistent_429"
        elif any(item.skipped for item in records):
            experiment_status = "partially_completed"
        else:
            experiment_status = "completed"
    notes = [
        "This is provider telemetry, not threat-quality evaluation.",
        "429 is rate limiting, not a model false negative.",
        "503 is unavailability, not a model false positive.",
        "Historical 1.70/1.75 HTTP counts are not statistically merged with this matrix.",
    ]
    if all(item.error_class == "rate_limited" for item in executed if not item.skipped) and executed:
        notes.append("Every executed request returned 429; this matrix cannot separate pacing from account/provider availability.")
    return GeminiAvailabilityReport(
        experiment_status=experiment_status,  # type: ignore[arg-type]
        model=model,
        endpoint_hostname=endpoint_hostname,
        configured_timeout_s=configured_timeout_s,
        configured_pacing_interval_s=configured_pacing_interval_s,
        key_configured=key_configured,
        cold_start=next((item for item in records if item.phase == "cold_start"), None),
        intervals=[summarize_interval(records, interval) for interval in INTERVALS_SECONDS],
        requests=records,
        total_requests=len(executed),
        successful_requests=len(successes),
        http_status_counts=dict(http_counts),
        error_class_counts=dict(class_counts),
        availability_rate=(len(successes) / len(executed)) if executed else None,
        latency_ms_median=statistics.median(lats) if lats else None,
        latency_ms_min=min(lats) if lats else None,
        latency_ms_max=max(lats) if lats else None,
        provider_status=status,
        recommendation=recommendation_for(status, key_configured),
        historical_comparison=historical_comparison(),
        stopped_persistent_429=stopped_persistent_429,
        notes=notes,
    )


def run_gemini_availability(
    provider: ProbeProvider | None = None,
    *,
    sleeper: Callable[[float], None] | None = None,
    config: GeminiConfig | None = None,
) -> GeminiAvailabilityReport:
    cfg = config or GeminiConfig.from_env()
    sleep_fn = sleeper or time.sleep
    specs = build_request_matrix()
    records: list[AvailabilityRequestRecord] = []
    if provider is None and not cfg.api_key:
        skipped = [
            AvailabilityRequestRecord(
                request_index=spec.request_index,
                phase=spec.phase,
                interval_seconds=spec.interval_seconds,
                sequence_in_interval=spec.sequence_in_interval,
                timestamp=utc_now().isoformat(),
                provider="gemini",
                model=cfg.model,
                success=False,
                error_class="authentication_failed",
                skipped=True,
                skip_reason="GEMINI_API_KEY is not set",
            )
            for spec in specs
        ]
        return evaluate_from_records(
            skipped,
            model=cfg.model,
            key_configured=False,
            endpoint_hostname=_hostname(cfg.base_url),
            configured_timeout_s=cfg.timeout,
            configured_pacing_interval_s=None,
            stopped_persistent_429=False,
            experiment_status="configuration_failed",
        )
    llm: ProbeProvider = provider or GeminiProvider(cfg)
    streak_429 = 0
    stop = False
    last_interval: float | None = None
    for spec in specs:
        if stop:
            records.append(
                AvailabilityRequestRecord(
                    request_index=spec.request_index,
                    phase=spec.phase,
                    interval_seconds=spec.interval_seconds,
                    sequence_in_interval=spec.sequence_in_interval,
                    timestamp=utc_now().isoformat(),
                    provider="gemini",
                    model=cfg.model,
                    success=False,
                    error_class="rate_limited",
                    skipped=True,
                    skip_reason="stopped after persistent HTTP 429",
                )
            )
            continue
        if spec.phase == "interval" and spec.interval_seconds:
            if spec.sequence_in_interval and spec.sequence_in_interval > 1:
                sleep_fn(spec.interval_seconds)
            elif last_interval is not None and spec.sequence_in_interval == 1:
                sleep_fn(spec.interval_seconds)
        started = utc_now()
        wall = time.perf_counter()
        result = llm.generate_structured(MINIMAL_SYSTEM, MINIMAL_USER, "availability")
        elapsed = result.elapsed_ms if result.elapsed_ms is not None else int((time.perf_counter() - wall) * 1000)
        http_status = result.http_status
        if http_status is None and result.error_message:
            match = _HTTP_RE.search(result.error_message)
            if match:
                http_status = int(match.group(1))
        error_class = classify_error(result.error_code, result.error_message, http_status, result.ok)
        records.append(
            AvailabilityRequestRecord(
                request_index=spec.request_index,
                phase=spec.phase,
                interval_seconds=spec.interval_seconds,
                sequence_in_interval=spec.sequence_in_interval,
                timestamp=started.isoformat(),
                provider=result.provider or "gemini",
                model=result.model or cfg.model,
                http_status=http_status,
                elapsed_ms=elapsed,
                success=result.ok,
                error_class=error_class,
                schema_valid=_schema_valid(result),
                provider_error_code=_sanitize_text(result.error_code),
            )
        )
        if spec.phase == "interval":
            last_interval = spec.interval_seconds
            if error_class == "rate_limited":
                streak_429 += 1
            else:
                streak_429 = 0
            if streak_429 >= PERSISTENT_429_STREAK:
                stop = True
    return evaluate_from_records(
        records,
        model=cfg.model,
        key_configured=bool(cfg.api_key) or provider is not None,
        endpoint_hostname=_hostname(cfg.base_url),
        configured_timeout_s=cfg.timeout,
        configured_pacing_interval_s=None,
        stopped_persistent_429=stop,
    )


def format_availability_summary(report: GeminiAvailabilityReport) -> str:
    lines = [
        "# Gemini availability characterization",
        "",
        "Provider telemetry only. Not threat-quality evaluation and not a CONTROL vs TROPIC comparison.",
        "",
        f"schema={report.schema_version} status={report.experiment_status} model={report.model} "
        f"provider_status={report.provider_status} recommendation={report.recommendation} winner={report.declared_winner}",
        f"total_requests={report.total_requests} successful={report.successful_requests} "
        f"availability_rate={report.availability_rate} http={report.http_status_counts}",
        f"error_classes={report.error_class_counts} latency_ms median/min/max="
        f"{report.latency_ms_median}/{report.latency_ms_min}/{report.latency_ms_max}",
        "",
        "## Cold start",
        "",
    ]
    cold = report.cold_start
    if cold is None:
        lines.append("not recorded")
    else:
        lines.append(
            f"timestamp={cold.timestamp} http={cold.http_status} elapsed_ms={cold.elapsed_ms} "
            f"success={cold.success} error_class={cold.error_class} skipped={cold.skipped}"
        )
    lines.extend(["", "## Interval matrix", ""])
    for item in report.intervals:
        lines.append(
            f"- {item.interval_seconds}s: requests={item.requests} successes={item.successes} "
            f"429={item.count_429} 503={item.count_503} other={item.other_failures} "
            f"success_rate={item.success_rate} latency_ms median/min/max="
            f"{item.latency_ms_median}/{item.latency_ms_min}/{item.latency_ms_max}"
        )
    hist = report.historical_comparison
    t70 = hist.get("task_1_70") or {}
    t75 = hist.get("task_1_75") or {}
    lines.extend(
        [
            "",
            "## Historical live-pilot telemetry (not merged)",
            "",
            f"Task 1.70: {t70.get('requests')} requests http={t70.get('http')}",
            f"Task 1.75: {t75.get('requests')} requests http={t75.get('http')}",
            "",
            "## Decision",
            "",
            f"provider_status={report.provider_status}",
            f"recommendation={report.recommendation}",
            "Do not launch another live quality experiment from this module.",
            "",
            "## Notes",
            "",
        ]
    )
    lines.extend(f"- {note}" for note in report.notes)
    return "\n".join(lines) + "\n"


def write_artifacts(report: GeminiAvailabilityReport, directory: Path | None = None) -> tuple[Path, Path]:
    directory = directory or (_repo_root() / "experiments" / "results")
    directory.mkdir(parents=True, exist_ok=True)
    stamp = utc_now().strftime("%Y%m%dT%H%M%SZ")
    json_path = directory / f"gemini_availability_{stamp}.json"
    md_path = directory / f"gemini_availability_{stamp}_summary.md"
    json_path.write_text(json.dumps(_sanitize(report.model_dump(mode="json")), indent=2))
    md_path.write_text(format_availability_summary(report))
    return json_path, md_path


def main(argv: list[str] | None = None) -> int:
    del argv
    report = run_gemini_availability()
    json_path, md_path = write_artifacts(report)
    print(
        f"status={report.experiment_status} provider_status={report.provider_status} "
        f"recommendation={report.recommendation} requests={report.total_requests}"
    )
    print(f"wrote {json_path} {md_path}")
    return 0 if report.experiment_status != "configuration_failed" else 2


if __name__ == "__main__":
    raise SystemExit(main())
