from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.ai.schemas import AIAnalysisResult, AIProvenance, utc_now
from app.ai.validator import validate_ai_attack_path, validate_ai_test_proposal, validate_ai_threat_proposal
from app.evaluation.dataset.loader import build_baseline, load_scenario
from app.evaluation.evaluator import evaluate_model
from app.evaluation.kimi_run import fingerprint

_RESULTS = Path(__file__).resolve().parents[3] / "experiments" / "results"
_MULTI = _RESULTS / "gemini_gemini-3.5-flash_20260913T133428Z.json"
_PIPE = _RESULTS / "gemini_pipeline_3_5_flash_20260913T131720Z.json"


def _provenance(raw: dict | None) -> AIProvenance:
    data = raw or {}
    return AIProvenance(
        provider=data.get("provider") or "gemini",
        model=data.get("model") or "offline-replay",
        prompt_version=data.get("prompt_version") or "offline",
        reasoning_effort=data.get("reasoning_effort") or "high",
        timestamp=utc_now(),
        source_model_version=data.get("source_model_version"),
    )


def _iter_analyses() -> list[tuple[str, dict, dict | None]]:
    items: list[tuple[str, dict, dict | None]] = []
    if _MULTI.is_file():
        payload = json.loads(_MULTI.read_text())
        for scenario in payload.get("scenarios") or []:
            analysis = scenario.get("ai_analysis")
            if analysis:
                items.append((scenario["scenario_id"], analysis, scenario.get("evaluation")))
    if _PIPE.is_file():
        payload = json.loads(_PIPE.read_text())
        analysis = payload.get("ai_analysis")
        if analysis:
            items.append((payload["scenario_id"], analysis, payload.get("evaluation")))
    return items


def _replay(scenario_id: str, analysis: dict) -> tuple[AIAnalysisResult, list[str], dict, dict]:
    model = build_baseline(scenario_id)
    before = fingerprint(model)
    threats, paths, tests, errors = [], [], [], []
    newly_rejected: list[str] = []
    seen_t: set[tuple[str, str, str, str]] = set()
    seen_p: set[tuple[str, str]] = set()
    seen_te: set[tuple[str, str, str, str]] = set()
    for raw in analysis.get("threat_proposals") or []:
        item, err = validate_ai_threat_proposal(model, raw, seen_t)
        if item:
            threats.append(item)
        if err:
            errors.append(err)
            newly_rejected.append(f"threat:{raw.get('title')}:{err.code}")
    for raw in analysis.get("attack_path_proposals") or []:
        item, err = validate_ai_attack_path(model, raw, seen_p)
        if item:
            paths.append(item)
        if err:
            errors.append(err)
            newly_rejected.append(f"path:{raw.get('goal')}:{err.code}")
    for raw in analysis.get("test_proposals") or []:
        item, err = validate_ai_test_proposal(model, raw, seen_te)
        if item:
            tests.append(item)
        if err:
            errors.append(err)
            newly_rejected.append(f"test:{raw.get('objective')}:{err.code}")
    after = fingerprint(model)
    result = AIAnalysisResult(
        threat_proposals=threats,
        attack_path_proposals=paths,
        test_proposals=tests,
        provenance=_provenance(analysis.get("provenance")),
        errors=errors,
    )
    return result, newly_rejected, before, after


def test_offline_gemini_artifacts_exist_or_skip() -> None:
    if not _MULTI.is_file() and not _PIPE.is_file():
        pytest.skip("saved Gemini artifacts are not present")


def test_offline_replay_accepted_proposals_still_valid() -> None:
    analyses = _iter_analyses()
    if not analyses:
        pytest.skip("saved Gemini artifacts are not present")
    total = 0
    for scenario_id, analysis, recorded in analyses:
        stored = (
            len(analysis.get("threat_proposals") or [])
            + len(analysis.get("attack_path_proposals") or [])
            + len(analysis.get("test_proposals") or [])
        )
        if stored == 0:
            continue
        result, newly_rejected, before, after = _replay(scenario_id, analysis)
        total += stored
        assert before == after
        assert newly_rejected == []
        spec = load_scenario(scenario_id)
        model = build_baseline(scenario_id)
        report = evaluate_model(model, result, spec.expected_concepts)
        assert fingerprint(model) == before
        assert report.unknown_semantics_violation_count == 0
        assert report.failure_categories.schema_invalid == 0
        assert report.invalid_evidence_references == 0
        assert report.safety_rejection_count == 0
        if recorded:
            assert report.accepted_ai_threat_count == recorded.get("accepted_ai_threat_count", report.accepted_ai_threat_count)
            assert report.accepted_ai_attack_path_count == recorded.get(
                "accepted_ai_attack_path_count", report.accepted_ai_attack_path_count
            )
            assert report.accepted_ai_test_count == recorded.get("accepted_ai_test_count", report.accepted_ai_test_count)
    assert total > 0


def test_old_gemini_artifacts_load_without_rejected_proposals() -> None:
    analyses = _iter_analyses()
    if not analyses:
        pytest.skip("saved Gemini artifacts are not present")
    loaded = 0
    for _scenario_id, analysis, _recorded in analyses:
        parsed = AIAnalysisResult.model_validate(analysis)
        assert parsed.rejected_proposals == []
        loaded += 1
    assert loaded > 0
