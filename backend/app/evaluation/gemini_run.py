"""Controlled Gemini evaluation artifact runner (Task 1.18).

Uses GeminiProvider behind PacedLLMProvider. Does not merge AI proposals into CanonicalModel.
Does not call NVIDIA. Does not retry failed requests. Does not execute this module in Task 1.18.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from app.ai.gemini import GeminiConfig
from app.ai.provider import GeminiProvider, LLMProvider
from app.evaluation.experiment import ExperimentConfig
from app.evaluation.kimi_run import SCENARIO_IDS, run_scenario, sanitize
from app.evaluation.pacing import PacedLLMProvider, request_interval_seconds
from app.ai.schemas import utc_now


def gemini_experiment_config() -> ExperimentConfig:
    return ExperimentConfig(
        scenario_ids=list(SCENARIO_IDS),
        provider="gemini",
        model=GeminiConfig.from_env().model,
        reasoning_effort="high",
        repeat_count=1,
    )


def paced_gemini_provider(inner: LLMProvider | None = None) -> PacedLLMProvider:
    return PacedLLMProvider(inner or GeminiProvider())


def run_gemini_evaluation(provider: LLMProvider | None = None) -> dict[str, Any]:
    config = gemini_experiment_config()
    chosen = provider or paced_gemini_provider()
    scenarios: list[dict[str, Any]] = []
    for scenario_id in config.scenario_ids:
        try:
            item = run_scenario(scenario_id, chosen, config)
            item["gemini_call_ok"] = item.pop("kimi_call_ok")
            scenarios.append(item)
        except Exception as exc:  # noqa: BLE001 — continue remaining scenarios
            scenarios.append(
                {
                    "scenario_id": scenario_id,
                    "provider": config.provider,
                    "model": config.model,
                    "prompt_versions": config.prompt_versions,
                    "reasoning_effort": config.reasoning_effort,
                    "timestamp": utc_now().isoformat(),
                    "duration_ms": 0,
                    "status": "runner_error",
                    "gemini_call_ok": False,
                    "baseline_mutated": False,
                    "baseline_before": None,
                    "baseline_after": None,
                    "ai_analysis": None,
                    "evaluation": None,
                    "errors": [{"code": "runner_error", "message": type(exc).__name__}],
                }
            )
    attempted = len(scenarios)
    succeeded = sum(1 for item in scenarios if item.get("gemini_call_ok"))
    failed = attempted - succeeded
    payload = {
        "config": {
            "provider": config.provider,
            "model": config.model,
            "reasoning_effort": config.reasoning_effort,
            "stream": False,
            "prompt_versions": config.prompt_versions,
            "repeat_count": config.repeat_count,
            "scenario_ids": config.scenario_ids,
            "request_interval_seconds": request_interval_seconds(),
        },
        "attempted": attempted,
        "successful_gemini_calls": succeeded,
        "failed_gemini_calls": failed,
        "scenarios": scenarios,
    }
    return sanitize(payload)


def write_artifacts(payload: dict[str, Any], directory: Path) -> tuple[Path, Path]:
    directory.mkdir(parents=True, exist_ok=True)
    stamp = utc_now().strftime("%Y%m%dT%H%M%SZ")
    model_slug = str(payload.get("config", {}).get("model") or "gemini").replace("/", "-")
    json_path = directory / f"gemini_{model_slug}_{stamp}.json"
    md_path = directory / f"gemini_{model_slug}_{stamp}_summary.md"
    if json_path.exists() or md_path.exists():
        stamp = utc_now().strftime("%Y%m%dT%H%M%S%fZ")
        json_path = directory / f"gemini_{model_slug}_{stamp}.json"
        md_path = directory / f"gemini_{model_slug}_{stamp}_summary.md"
    json_path.write_text(json.dumps(payload, indent=2))
    md_path.write_text(
        "# Gemini evaluation summary\n\n"
        "These figures are evaluation proxies. They are not accuracy, precision, recall, or "
        "vulnerability-discovery claims.\n"
    )
    return json_path, md_path


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    out_dir = Path(args[0] if args else "/tmp/gemini_eval")
    payload = run_gemini_evaluation()
    json_path, md_path = write_artifacts(payload, out_dir)
    print(f"wrote {json_path.name} {md_path.name}")
    print(
        f"attempted={payload['attempted']} successful={payload['successful_gemini_calls']} "
        f"failed={payload['failed_gemini_calls']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
