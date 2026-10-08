from __future__ import annotations

import hashlib
from pathlib import Path

import pytest
from pydantic import ValidationError

from app.evaluation.ai_concept_aliases import CONCEPT_ALIASES
from app.evaluation.ai_ground_truth import FROZEN_REVIEWED_THREAT_CONCEPT_IDS, REVIEWED_THREAT_CONCEPTS, TASK_1_66_ITEM_IDS
from app.evaluation.ai_ground_truth_expansion import TASK_1_74_EXPANSION_ITEM_IDS
from app.evaluation.release_audit import (
    PROVIDER_STATE,
    SCHEMA_VERSION,
    ResearchReleaseAudit,
    evaluate_release_audit,
    format_release_audit_summary,
    write_artifacts,
)
from app.evaluation.reports import format_release_audit_summary as format_hook
from app.evaluation.tropic_ai_impact_evaluation import GATEWAY_AI_CONTEXT_RECORD_IDS

_REPO = Path(__file__).resolve().parents[3]
_PINNED = [
    _REPO / "experiments/results/live_llm_pilot_20260918T233032Z.json",
    _REPO / "experiments/results/live_llm_expanded_gt_pilot_20260919T004416Z.json",
    _REPO / "experiments/results/gemini_availability_20260919T011332Z.json",
]


@pytest.fixture(scope="module")
def audit() -> ResearchReleaseAudit:
    return evaluate_release_audit()


def test_schema_claims_and_no_live_provider(audit: ResearchReleaseAudit, tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        ResearchReleaseAudit(
            generated_at="x",
            release_status="x",
            extra_field="no",  # type: ignore[call-arg]
        )
    assert audit.schema_version == SCHEMA_VERSION
    assert audit.schema_version == "research_release_audit_v1"
    assert audit.provider_state == PROVIDER_STATE
    assert audit.provider_state == "provider_still_unstable"
    assert audit.declared_winner is False
    assert audit.passed is True
    assert audit.repeatable is True
    statuses = {c.claim_id: c.status for c in audit.claims}
    assert statuses["c1"] == "supported"
    assert statuses["c2"] == "supported"
    assert statuses["c3"] == "supported"
    assert statuses["c4"] == "partially_supported"
    assert statuses["c8"] == "not_supported"
    assert statuses["c9"] == "supported"
    source = (Path(__file__).resolve().parents[2] / "app/evaluation/release_audit.py").read_text()
    assert "complete_gemini" not in source
    assert "GeminiProvider" not in source
    assert "another Gemini" in audit.next_development_phase
    summary = format_release_audit_summary(audit)
    assert "winner=False" in summary
    assert format_hook(audit) == summary
    json_path, md_path = write_artifacts(audit, tmp_path)
    dumped = json_path.read_text() + md_path.read_text()
    assert "GEMINI_API_KEY" not in dumped
    assert "Bearer " not in dumped


def test_layers_gateway_and_demos(audit: ResearchReleaseAudit) -> None:
    layer_a = next(item for item in audit.layers if item.name == "A_deterministic")
    counts = layer_a.detail["counts"]
    assert (
        counts["component_count"],
        counts["interface_count"],
        counts["data_flow_count"],
        counts["attack_surface_count"],
        counts["threat_count"],
        counts["attack_tree_count"],
        counts["security_test_count"],
        counts["validation_result_count"],
    ) == (6, 4, 8, 15, 58, 58, 117, 117)
    tropic = next(item for item in audit.layers if item.name == "C_tropic")
    assert tropic.detail["candidates"] == 12
    assert tropic.detail["ai_context"] == 7
    assert tropic.detail["direct"] == 4
    assert tropic.detail["conditional"] == 3
    assert tropic.detail["not_relevant"] == 5
    assert tropic.detail["context_ids"] == GATEWAY_AI_CONTEXT_RECORD_IDS
    gt = next(item for item in audit.layers if item.name == "E_ground_truth")
    cov = gt.detail["expanded_coverage"]
    assert round(cov["concept_family_coverage"], 3) == 0.923
    assert all(item.status == "passed" for item in audit.demo_readiness)
    assert audit.release_status == "offline_demo_ready_provider_limited_live"
    assert len(audit.capabilities) >= 15
    assert {item.area for item in audit.limitations} >= {"Provider", "Ground truth", "Matching", "TROPIC", "Validation", "Scope"}


def test_historical_pinned_artifacts_immutable_and_gt_frozen(audit: ResearchReleaseAudit) -> None:
    hashes = {path: hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else "" for path in _PINNED}
    evaluate_release_audit()
    for path, digest in hashes.items():
        if path.is_file():
            assert hashlib.sha256(path.read_bytes()).hexdigest() == digest
    present = {item.task: item.present for item in audit.lineage}
    if _PINNED[0].is_file():
        assert present.get("1.70") is True
        assert present.get("1.75") is True
        assert present.get("1.77") is True
    assert present.get("1.55") is False
    assert any(item.startswith("1.55") for item in audit.missing_artifacts)
    assert len(REVIEWED_THREAT_CONCEPTS) == 32
    assert len(FROZEN_REVIEWED_THREAT_CONCEPT_IDS) == 32
    assert len(TASK_1_74_EXPANSION_ITEM_IDS) == 20
    assert len(TASK_1_66_ITEM_IDS) == 19
    assert len(CONCEPT_ALIASES) == 21
    second = evaluate_release_audit()
    left = audit.model_dump(mode="json")
    right = second.model_dump(mode="json")
    left.pop("generated_at")
    right.pop("generated_at")
    assert left == right
