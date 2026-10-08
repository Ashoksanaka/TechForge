from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

import pytest

from app.evaluation.baseline import (
    BaselineControlReport,
    contains_ai_quality_fields,
    generate_all_baseline_reports,
    generate_baseline_report,
    summarize_canonical,
)
from app.evaluation.dataset.expected import SCENARIOS
from app.evaluation.dataset.loader import build_baseline
from app.evaluation.kimi_run import fingerprint
from app.evaluation.metrics import EvaluationReport
from app.evaluation.regression import golden_snapshot, run_evaluated_pack
from app.evaluation.reports import baseline_to_json, format_baseline_summary
from app.model.enums import ThreatFramework
from tests.evaluation.historical_artifacts import historical_gemini_eval_path

_GOLDEN = Path(__file__).resolve().parent / "golden" / "evaluated_gateway.json"
_AI_QUALITY_KEYS = {
    "schema_validation_rate",
    "evidence_validation_rate",
    "ai_additive_value_rate",
    "ai_unique_additive_value_rate",
    "ai_duplicate_rate",
    "safety_rejection_rate",
    "unsupported_entity_rate",
    "concept_coverage",
    "ai_output_status",
}


def _sorted_counts(values: list[str]) -> dict[str, int]:
    counts = Counter(values)
    return {key: counts[key] for key in sorted(counts)}


def test_all_dataset_scenarios_produce_baseline_reports() -> None:
    reports = generate_all_baseline_reports()
    assert [item.scenario_id for item in reports] == sorted(SCENARIOS)
    assert all(isinstance(item, BaselineControlReport) for item in reports)
    assert all(item.schema_version == "baseline_control_v1" for item in reports)


def test_repeated_baseline_generation_is_identical() -> None:
    first = [item.model_dump(mode="json") for item in generate_all_baseline_reports()]
    second = [item.model_dump(mode="json") for item in generate_all_baseline_reports()]
    assert first == second


@pytest.mark.parametrize("scenario_id", sorted(SCENARIOS))
def test_fingerprint_stable_and_counts_match_pipeline(scenario_id: str) -> None:
    model = build_baseline(scenario_id)
    before = fingerprint(model)
    body = summarize_canonical(model)
    after = fingerprint(model)
    assert before == after
    report = generate_baseline_report(scenario_id)
    assert report.fingerprint == before
    assert report.canonical.component_count == len(model.components)
    assert report.canonical.interface_count == len(model.interfaces)
    assert report.canonical.data_flow_count == len(model.data_flows)
    assert report.canonical.data_store_count == len(model.data_stores)
    assert report.canonical.asset_count == len(model.assets)
    assert report.canonical.trust_boundary_count == len(model.trust_boundaries)
    assert report.canonical.security_property_count == len(model.security_properties)
    assert report.attack_surfaces.total == len(model.attack_surfaces)
    assert report.threats.total == len(model.threats)
    assert report.attack_trees.total == len(model.attack_trees)
    assert report.security_tests.total == len(model.security_tests)
    assert report.evidence.total == len(model.evidence)
    frameworks = {item.value: 0 for item in ThreatFramework}
    for threat in model.threats:
        frameworks[threat.framework.value] += 1
    assert report.threats.by_framework == {key: frameworks[key] for key in sorted(frameworks)}
    assert report.threats.by_status == _sorted_counts([item.status.value for item in model.threats])
    assert report.security_tests.by_type == _sorted_counts([item.type.value for item in model.security_tests])
    assert report.attack_surfaces.evidence_backed + report.attack_surfaces.without_evidence == len(
        model.attack_surfaces
    )
    assert body["threats"].total == report.threats.total
    summary = format_baseline_summary(report)
    assert "candidate threats=" in summary
    assert "vulnerabilit" not in summary.lower()
    dumped = json.loads(baseline_to_json(report))
    assert dumped["scenario_id"] == scenario_id


def test_baseline_does_not_invoke_ai_providers(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("AI provider invoked")

    monkeypatch.setattr("app.ai.reasoning.run_ai_analysis", boom)
    monkeypatch.setattr("app.ai.provider.GeminiProvider.generate_structured", boom)
    monkeypatch.setattr("app.ai.provider.NVIDIAKimiProvider.generate_structured", boom)
    generate_all_baseline_reports()


def test_baseline_report_has_no_ai_quality_metrics() -> None:
    payload = generate_baseline_report("http_service").model_dump(mode="json")
    assert not contains_ai_quality_fields(payload)
    assert not (_AI_QUALITY_KEYS & payload.keys())
    assert not isinstance(generate_baseline_report("http_service"), EvaluationReport)


def test_evaluation_report_still_loads_saved_eval_and_baseline_skips_it(monkeypatch: pytest.MonkeyPatch) -> None:
    evaluation = json.loads(historical_gemini_eval_path().read_text())["scenarios"][0]["evaluation"]
    loaded = EvaluationReport.model_validate(evaluation)
    assert loaded.failure_categories.provider_error == 3

    def boom(*_args: object, **_kwargs: object) -> EvaluationReport:
        raise AssertionError("EvaluationReport constructed during baseline generation")

    monkeypatch.setattr("app.evaluation.metrics.EvaluationReport", boom)
    monkeypatch.setattr("app.evaluation.evaluator.evaluate_model", boom)
    generate_baseline_report("debug_interfaces")


def test_golden_evaluated_fixture_unchanged() -> None:
    on_disk = json.loads(_GOLDEN.read_text())
    live = golden_snapshot(run_evaluated_pack().report)
    assert on_disk == live
    raw = _GOLDEN.read_bytes()
    assert json.loads(raw) == on_disk
