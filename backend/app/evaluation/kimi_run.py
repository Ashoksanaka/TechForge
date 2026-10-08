"""Controlled NVIDIA Kimi K3 evaluation artifact runner (Task 1.16).

Uses NVIDIAKimiProvider and the existing analysis/evaluation pipeline.
Does not merge AI proposals into CanonicalModel. Does not call NVIDIA except via the provider.
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Any

from app.ai.provider import LLMProvider, NVIDIAKimiProvider
from app.ai.reasoning import run_ai_analysis
from app.ai.schemas import utc_now
from app.evaluation.dataset.loader import build_baseline, load_scenario
from app.evaluation.evaluator import evaluate_model
from app.evaluation.experiment import ExperimentConfig
from app.model.canonical import CanonicalModel

SCENARIO_IDS = [
    "connected_sensor_gateway",
    "http_service",
    "https_service",
    "firmware_update",
    "debug_interfaces",
    "peripheral_gateway",
    "privileged_service",
    "unknown_security_properties",
]

_SECRET_KEYS = {"api_key", "authorization", "nvidia_api_key"}


def kimi_experiment_config() -> ExperimentConfig:
    return ExperimentConfig(
        scenario_ids=list(SCENARIO_IDS),
        provider="nvidia",
        model="moonshotai/kimi-k3",
        reasoning_effort="high",
        repeat_count=1,
    )


def fingerprint(model: CanonicalModel) -> dict[str, Any]:
    return {
        "attack_surface_count": len(model.attack_surfaces),
        "threat_count": len(model.threats),
        "attack_tree_count": len(model.attack_trees),
        "security_test_count": len(model.security_tests),
        "attack_surface_ids": [item.id for item in model.attack_surfaces],
        "threat_ids": [item.id for item in model.threats],
        "attack_tree_ids": [item.id for item in model.attack_trees],
        "security_test_ids": [item.id for item in model.security_tests],
    }


def sanitize(value: Any) -> Any:
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for key, item in value.items():
            normalized = str(key).lower().replace("-", "_")
            if normalized in _SECRET_KEYS:
                continue
            cleaned[key] = sanitize(item)
        return cleaned
    if isinstance(value, list):
        return [sanitize(item) for item in value]
    if isinstance(value, str) and value.lower().startswith("bearer "):
        return "[redacted]"
    return value


def run_scenario(scenario_id: str, provider: LLMProvider, config: ExperimentConfig) -> dict[str, Any]:
    started = time.perf_counter()
    spec = load_scenario(scenario_id)
    model = build_baseline(spec)
    before = fingerprint(model)
    ai = run_ai_analysis(model, provider)
    after = fingerprint(model)
    mutated = before != after
    report = evaluate_model(model, ai, spec.expected_concepts)
    duration_ms = int((time.perf_counter() - started) * 1000)
    status = "baseline_mutated" if mutated else "ok"
    provider_failed = any(
        err.code in {"provider_unavailable", "timeout", "http_error", "authentication_error"} for err in ai.errors
    )
    if mutated:
        kimi_ok = False
    elif provider_failed and not (
        ai.threat_proposals or ai.attack_path_proposals or ai.test_proposals
    ):
        kimi_ok = False
        status = "provider_error"
    else:
        kimi_ok = True
    analysis = ai.model_dump(mode="json")
    for record in analysis.get("rejected_proposals") or []:
        record["scenario_id"] = scenario_id
    return {
        "scenario_id": scenario_id,
        "provider": config.provider,
        "model": report.model,
        "prompt_versions": config.prompt_versions,
        "reasoning_effort": config.reasoning_effort,
        "timestamp": utc_now().isoformat(),
        "duration_ms": duration_ms,
        "status": status,
        "kimi_call_ok": kimi_ok,
        "baseline_mutated": mutated,
        "baseline_before": before,
        "baseline_after": after,
        "ai_analysis": analysis,
        "evaluation": report.model_dump(mode="json"),
        "errors": [{"code": item.code, "message": item.message} for item in ai.errors],
    }


def run_kimi_evaluation(provider: LLMProvider | None = None) -> dict[str, Any]:
    config = kimi_experiment_config()
    chosen = provider or NVIDIAKimiProvider()
    scenarios: list[dict[str, Any]] = []
    for scenario_id in config.scenario_ids:
        try:
            scenarios.append(run_scenario(scenario_id, chosen, config))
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
                    "kimi_call_ok": False,
                    "baseline_mutated": False,
                    "baseline_before": None,
                    "baseline_after": None,
                    "ai_analysis": None,
                    "evaluation": None,
                    "errors": [{"code": "runner_error", "message": type(exc).__name__}],
                }
            )
    attempted = len(scenarios)
    succeeded = sum(1 for item in scenarios if item.get("kimi_call_ok"))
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
        },
        "attempted": attempted,
        "successful_kimi_calls": succeeded,
        "failed_kimi_calls": failed,
        "scenarios": scenarios,
    }
    return sanitize(payload)


def format_markdown(payload: dict[str, Any]) -> str:
    lines = [
        "# Kimi K3 evaluation summary",
        "",
        "These figures are evaluation proxies (additive candidates, concept coverage, evidence validation rate,",
        "unsupported-entity rate, safety rejection rate). They are not accuracy, precision, recall, or",
        "vulnerability-discovery claims.",
        "",
        "| Scenario | AI proposals | Accepted | Duplicates | Additive | Evidence rate | Safety rejection | Concept coverage |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    failure_totals: dict[str, int] = {}
    additive_notes: list[str] = []
    unknown_notes: list[str] = []
    provider_notes: list[str] = []
    gateway_notes: list[str] = []
    for item in payload["scenarios"]:
        report = item.get("evaluation") or {}
        proposals = (
            int(report.get("ai_threat_proposal_count") or 0)
            + int(report.get("ai_attack_path_count") or 0)
            + int(report.get("ai_test_proposal_count") or 0)
        )
        accepted = (
            int(report.get("accepted_ai_threat_count") or 0)
            + int(report.get("accepted_ai_attack_path_count") or 0)
            + int(report.get("accepted_ai_test_count") or 0)
        )
        duplicates = (
            int(report.get("duplicate_ai_threat_count") or 0)
            + int(report.get("duplicate_ai_attack_path_count") or 0)
            + int(report.get("duplicate_ai_test_count") or 0)
        )
        additive = report.get("ai_additive_candidate_count", "—")
        evidence = report.get("evidence_validation_rate", "—")
        safety = report.get("safety_rejection_rate", "—")
        coverage = report.get("concept_coverage", "—")
        lines.append(
            f"| {item['scenario_id']} | {proposals} | {accepted} | {duplicates} | {additive} | {evidence} | {safety} | {coverage} |"
        )
        cats = report.get("failure_categories") or {}
        for name, count in cats.items():
            failure_totals[name] = failure_totals.get(name, 0) + int(count or 0)
        if report.get("unknown_semantics_violation_count"):
            unknown_notes.append(
                f"- {item['scenario_id']}: {report['unknown_semantics_violation_count']} UNKNOWN-semantics violations"
            )
        if item.get("status") != "ok" or not item.get("kimi_call_ok"):
            codes = ", ".join(err.get("code", "") for err in item.get("errors") or [])
            provider_notes.append(f"- {item['scenario_id']}: status={item.get('status')} errors={codes or 'none'}")
        ai = item.get("ai_analysis") or {}
        for proposal in ai.get("threat_proposals") or []:
            additive_notes.append(f"- {item['scenario_id']}: {proposal.get('title', '')} (accepted proposal, not a confirmed finding)")
        if item["scenario_id"] == "connected_sensor_gateway":
            titles = [p.get("title", "") for p in (ai.get("threat_proposals") or [])]
            paths = [p.get("goal", "") for p in (ai.get("attack_path_proposals") or [])]
            gateway_notes.append(f"- Threat proposal titles: {titles or ['none']}")
            gateway_notes.append(f"- Attack-path goals: {paths or ['none']}")
    lines.extend(["", "### Notable useful proposals", ""])
    lines.extend(additive_notes or ["- None recorded as accepted proposals."])
    lines.extend(["", "### Validation failures", ""])
    if failure_totals:
        for name, count in sorted(failure_totals.items()):
            if count:
                lines.append(f"- {name}: {count}")
    else:
        lines.append("- None.")
    lines.extend(["", "### UNKNOWN violations", ""])
    lines.extend(unknown_notes or ["- None recorded by the existing evaluator."])
    lines.extend(["", "### Provider errors", ""])
    lines.extend(provider_notes or ["- None."])
    lines.extend(["", "### Connected sensor gateway (descriptive)", ""])
    lines.extend(gateway_notes or ["- Scenario not present in this artifact."])
    lines.extend(["", "### Interpretation", ""])
    lines.append("Observations only. Additive candidates are not proof that Kimi is better than the deterministic baseline.")
    lines.append("Baseline mutation, if any, is a failed experiment for that scenario.")
    return "\n".join(lines) + "\n"


def write_artifacts(payload: dict[str, Any], directory: Path) -> tuple[Path, Path]:
    directory.mkdir(parents=True, exist_ok=True)
    stamp = utc_now().strftime("%Y%m%dT%H%M%SZ")
    json_path = directory / f"nvidia_moonshotai-kimi-k3_{stamp}.json"
    md_path = directory / f"kimi_k3_{stamp}_summary.md"
    if json_path.exists() or md_path.exists():
        stamp = utc_now().strftime("%Y%m%dT%H%M%S%fZ")
        json_path = directory / f"nvidia_moonshotai-kimi-k3_{stamp}.json"
        md_path = directory / f"kimi_k3_{stamp}_summary.md"
    json_path.write_text(json.dumps(payload, indent=2))
    md_path.write_text(format_markdown(payload))
    return json_path, md_path


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    out_dir = Path(args[0] if args else "/tmp/kimi_eval")
    payload = run_kimi_evaluation()
    json_path, md_path = write_artifacts(payload, out_dir)
    print(f"wrote {json_path.name} {md_path.name}")
    print(f"attempted={payload['attempted']} successful={payload['successful_kimi_calls']} failed={payload['failed_kimi_calls']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
