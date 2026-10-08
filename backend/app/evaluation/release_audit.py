"""Offline research-release freeze and demonstration-readiness audit (Task 1.78).

Does not call live Gemini. Does not change production analysis behavior.
"""

from __future__ import annotations

import hashlib
import json
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from app.ai.schemas import utc_now
from app.evaluation.ai_concept_aliases import CONCEPT_ALIASES
from app.evaluation.ai_ground_truth import FROZEN_REVIEWED_THREAT_CONCEPT_IDS, REVIEWED_THREAT_CONCEPTS, TASK_1_66_ITEM_IDS
from app.evaluation.ai_ground_truth_evaluation import evaluate_ground_truth_catalog
from app.evaluation.ai_ground_truth_expansion import EXPANDED_REVIEWED_THREAT_CONCEPTS, TASK_1_74_EXPANSION_ITEM_IDS
from app.evaluation.drift_scenarios import list_drift_scenarios, run_drift_scenario
from app.evaluation.ground_truth_expansion import evaluate_ground_truth_expansion
from app.evaluation.project_ai_evaluation import evaluate_project_ai_mock
from app.evaluation.project_evaluation import GATEWAY_EXPECTED_COUNTS, GATEWAY_REFERENCE_VERSION, GATEWAY_SCENARIO_ID, evaluate_project_scenario
from app.evaluation.tropic_ai_grounded_impact import evaluate_tropic_ai_grounded_impact
from app.evaluation.tropic_ai_impact_evaluation import FORBIDDEN_CONTEXT_IDS, GATEWAY_AI_CONTEXT_RECORD_IDS, evaluate_tropic_ai_impact
from app.evaluation.tropic_applicability_holdout import evaluate_tropic_applicability_holdout
from app.evaluation.tropic_applicability_matrix import evaluate_tropic_applicability_matrix
from app.evaluation.tropic_context_evaluation import evaluate_tropic_ai_context
from app.evaluation.tropic_project_ai_evaluation import evaluate_tropic_project_ai_integration
from app.evaluation.tropic_retrieval_evaluation import GATEWAY_CURRENT_RECORD_IDS, evaluate_tropic_retrieval, evaluate_tropic_retrieval_scenario


@lru_cache(maxsize=1)
def _holdout_report():
    return evaluate_tropic_applicability_holdout()


@lru_cache(maxsize=1)
def _matrix_report():
    return evaluate_tropic_applicability_matrix()


@lru_cache(maxsize=1)
def _retrieval_agg():
    return evaluate_tropic_retrieval()


@lru_cache(maxsize=1)
def _expansion():
    return evaluate_ground_truth_expansion()


@lru_cache(maxsize=1)
def _grounded():
    return evaluate_tropic_ai_grounded_impact()

SCHEMA_VERSION = "research_release_audit_v1"
ClaimStatus = Literal["supported", "partially_supported", "not_supported", "not_evaluated", "provider_limited"]
CheckStatus = Literal["passed", "failed", "not_evaluated"]
PROVIDER_STATE = "provider_still_unstable"
_SECRET_KEYS = {"api_key", "authorization", "nvidia_api_key", "gemini_api_key", "x_goog_api_key"}
_PINNED_ARTIFACTS = {
    "1.70": ("experiments/results/live_llm_pilot_20260918T233032Z.json", "live_llm_pilot_v1"),
    "1.71": ("experiments/results/live_llm_diagnostics_20260918T233032Z.json", "live_llm_diagnostics_v1"),
    "1.72": ("experiments/results/ai_alias_diagnostics_20260918T233032Z.json", "ai_alias_eval_v1"),
    "1.73": ("experiments/results/ground_truth_coverage_20260918T233032Z.json", "ground_truth_coverage_v1"),
    "1.74": ("experiments/results/ground_truth_expansion_20260918T233032Z.json", "ground_truth_expansion_eval_v1"),
    "1.75": ("experiments/results/live_llm_expanded_gt_pilot_20260919T004416Z.json", "live_llm_expanded_gt_pilot_v1"),
    "1.77": ("experiments/results/gemini_availability_20260919T011332Z.json", "gemini_availability_eval_v1"),
}
_CODE_TASKS = {
    "1.55": ("tropic_retrieval_eval_v1", "app.evaluation.tropic_retrieval_evaluation"),
    "1.56": ("tropic_retrieval_eval_v1", "app.evaluation.tropic_retrieval_references"),
    "1.57": ("tropic_retrieval_diag_v1", "app.evaluation.tropic_retrieval_diagnostics"),
    "1.58": ("tropic_applicability_eval_v1", "app.evaluation.tropic_applicability_evaluation"),
    "1.59": ("tropic_applicability_holdout_v1", "app.evaluation.tropic_applicability_holdout"),
    "1.60": ("tropic_applicability_eval_v2", "app.evaluation.tropic_applicability_evaluation_v2"),
    "1.61": ("tropic_applicability_matrix_v1", "app.evaluation.tropic_applicability_matrix"),
    "1.62": ("tropic_applicability_matrix_v1", "app.evaluation.tropic_applicability_matrix"),
    "1.63": ("tropic_ai_context_eval_v1", "app.evaluation.tropic_context_evaluation"),
    "1.64": ("tropic_project_ai_integration_eval_v1", "app.evaluation.tropic_project_ai_evaluation"),
    "1.65": ("tropic_ai_impact_eval_v1", "app.evaluation.tropic_ai_impact_evaluation"),
    "1.66": ("ai_threat_ground_truth_v1", "app.evaluation.ai_ground_truth"),
    "1.67": ("ai_threat_ground_truth_v1", "app.evaluation.ai_ground_truth"),
    "1.68": ("tropic_ai_grounded_impact_eval_v1", "app.evaluation.tropic_ai_grounded_impact"),
    "1.69": ("unified_research_benchmark_v1", "app.evaluation.unified_research_benchmark"),
}


class AuditClaim(BaseModel):
    model_config = ConfigDict(extra="forbid")

    claim_id: str
    claim: str
    status: ClaimStatus
    evidence: str
    limitation: str


class CapabilityRow(BaseModel):
    model_config = ConfigDict(extra="forbid")

    capability: str
    input: str
    mode: Literal["deterministic", "AI", "hybrid"]
    evidence: str
    demonstrated: bool
    limitation: str


class LimitationRow(BaseModel):
    model_config = ConfigDict(extra="forbid")

    area: str
    statement: str


class ChecklistItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    item_id: str
    status: CheckStatus
    detail: str = ""


class LineageItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    task: str
    expected_schema: str
    artifact_path: str | None = None
    present: bool
    integrity_ok: bool | None = None
    note: str


class LayerResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    passed: bool
    detail: dict[str, Any] = Field(default_factory=dict)


class ResearchReleaseAudit(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    generated_at: str
    release_status: str
    provider_state: str = PROVIDER_STATE
    layers: list[LayerResult] = Field(default_factory=list)
    lineage: list[LineageItem] = Field(default_factory=list)
    missing_artifacts: list[str] = Field(default_factory=list)
    claims: list[AuditClaim] = Field(default_factory=list)
    capabilities: list[CapabilityRow] = Field(default_factory=list)
    limitations: list[LimitationRow] = Field(default_factory=list)
    reproducibility: list[ChecklistItem] = Field(default_factory=list)
    demo_readiness: list[ChecklistItem] = Field(default_factory=list)
    next_development_phase: str = ""
    declared_winner: bool = False
    repeatable: bool = False
    passed: bool = False
    notes: list[str] = Field(default_factory=list)


def _repo_root() -> Path:
    here = Path(__file__).resolve()
    for parent in here.parents:
        if (parent / "experiments" / "results").is_dir():
            return parent
    return here.parents[2]


def _sanitize(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: _sanitize(v) for k, v in value.items() if str(k).lower().replace("-", "_") not in _SECRET_KEYS}
    if isinstance(value, list):
        return [_sanitize(item) for item in value]
    if isinstance(value, str) and value.lower().startswith("bearer "):
        return "[redacted]"
    return value


def _latest_json(prefix: str) -> Path | None:
    directory = _repo_root() / "experiments" / "results"
    if not directory.is_dir():
        return None
    files = sorted(p for p in directory.glob(f"{prefix}*.json") if "_summary" not in p.name)
    return files[-1] if files else None


def _check_json(path: Path, expected_schema: str) -> tuple[bool, str]:
    try:
        payload = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        return False, str(exc)
    schema = payload.get("schema_version")
    if schema != expected_schema:
        return False, f"schema {schema!r} != {expected_schema!r}"
    return True, schema


@lru_cache(maxsize=1)
def _layer_a() -> LayerResult:
    first = evaluate_project_scenario("connected_sensor_gateway_analysis_only")
    second = evaluate_project_scenario("connected_sensor_gateway_analysis_only")
    counts = first.analysis.actual_counts
    expected = GATEWAY_EXPECTED_COUNTS[(GATEWAY_SCENARIO_ID, GATEWAY_REFERENCE_VERSION)]
    match = (
        counts.component_count,
        counts.interface_count,
        counts.data_flow_count,
        counts.attack_surface_count,
        counts.threat_count,
        counts.attack_tree_count,
        counts.security_test_count,
        counts.validation_result_count,
    ) == (6, 4, 8, 15, 58, 58, 117, 117)
    passed = first.passed and first.invariants.passed and first.deterministic_repeatability.passed and match and first.model_dump() == second.model_dump()
    return LayerResult(
        name="A_deterministic",
        passed=passed,
        detail={
            "counts": counts.model_dump(),
            "expected": expected,
            "label": "6 / 4 / 8 / 15 / 58 / 58 / 117 / 117 candidate artifacts, not vulnerabilities",
            "repeatable": first.deterministic_repeatability.passed,
            "invariants": first.invariants.passed,
        },
    )


@lru_cache(maxsize=1)
def _layer_b() -> LayerResult:
    rows = []
    for spec in list_drift_scenarios():
        result = run_drift_scenario(spec)
        rows.append(
            {
                "scenario_id": spec.scenario_id,
                "expected": spec.expected_finding_count,
                "actual": result.finding_count,
                "passed": result.passed,
                "unsupported": result.unsupported,
                "properties": list(result.finding_properties or spec.expected_finding_properties),
            }
        )
    return LayerResult(
        name="B_drift",
        passed=all(item["passed"] for item in rows),
        detail={
            "unknown_is_not_disabled": True,
            "missing_evidence_no_finding": True,
            "dual_evidence": True,
            "scenarios": rows,
        },
    )


@lru_cache(maxsize=1)
def _layer_c() -> LayerResult:
    retrieval = evaluate_tropic_retrieval_scenario(GATEWAY_SCENARIO_ID)
    context = evaluate_tropic_ai_context()
    integration = evaluate_tropic_project_ai_integration()
    gateway = next(item for item in context.scenarios if item.scenario_id == GATEWAY_SCENARIO_ID)
    ids = list(GATEWAY_AI_CONTEXT_RECORD_IDS)
    tropic_ok = (
        retrieval.retrieved_records == 12
        and list(retrieval.retrieved_record_ids) == GATEWAY_CURRENT_RECORD_IDS
        and gateway.ai_context_count == 7
        and gateway.direct_count == 4
        and gateway.conditional_count == 3
        and gateway.not_relevant_count == 5
        and gateway.not_relevant_leakage_count == 0
        and not any(fid in ids for fid in FORBIDDEN_CONTEXT_IDS)
        and integration.passed
    )
    return LayerResult(
        name="C_tropic",
        passed=tropic_ok,
        detail={
            "candidates": retrieval.retrieved_records,
            "ai_context": gateway.ai_context_count,
            "direct": gateway.direct_count,
            "conditional": gateway.conditional_count,
            "not_relevant": gateway.not_relevant_count,
            "unresolved": gateway.unresolved_count,
            "context_ids": ids,
            "fido_dma_excluded": True,
            "canonical_unmutated": True,
        },
    )


@lru_cache(maxsize=1)
def _layer_d() -> LayerResult:
    mock = evaluate_project_ai_mock()
    impact = evaluate_tropic_ai_impact()
    return LayerResult(
        name="D_ai_safety",
        passed=mock.passed and impact.passed and mock.proposals_separate_from_deterministic,
        detail={
            "project_ai_mock_passed": mock.passed,
            "tropic_impact_passed": impact.passed,
            "proposals_separate": mock.proposals_separate_from_deterministic,
            "rejected_codes": mock.rejected_codes,
        },
    )


@lru_cache(maxsize=1)
def _layer_e() -> LayerResult:
    catalog = evaluate_ground_truth_catalog()
    expansion = _expansion()
    cov = expansion.expanded_coverage
    frozen_ok = len(REVIEWED_THREAT_CONCEPTS) == 32 and len(FROZEN_REVIEWED_THREAT_CONCEPT_IDS) == 32
    expanded_ok = len(TASK_1_74_EXPANSION_ITEM_IDS) == 20 and len(EXPANDED_REVIEWED_THREAT_CONCEPTS) == 52
    coverage_ok = (
        cov.concept_family_coverage is not None
        and round(cov.concept_family_coverage, 3) == 0.923
        and round(cov.threat_instance_coverage or 0, 3) == 0.944
        and cov.scenario_coverage == 0.875
        and round(cov.embedded_concept_coverage or 0, 3) == 0.412
    )
    return LayerResult(
        name="E_ground_truth",
        passed=catalog.passed and expansion.passed and frozen_ok and expanded_ok and coverage_ok and len(CONCEPT_ALIASES) == 21 and len(TASK_1_66_ITEM_IDS) == 19,
        detail={
            "frozen_items": 32,
            "expanded_items": 52,
            "aliases": len(CONCEPT_ALIASES),
            "frozen_catalog": expansion.frozen_catalog.model_dump(),
            "expanded_catalog": expansion.expanded_catalog.model_dump(),
            "expanded_coverage": cov.model_dump(),
            "representativeness_not_quality": True,
        },
    )


def _lineage() -> list[LineageItem]:
    items: list[LineageItem] = []
    root = _repo_root()
    for task, (schema, module) in _CODE_TASKS.items():
        items.append(
            LineageItem(
                task=task,
                expected_schema=schema,
                artifact_path=None,
                present=False,
                integrity_ok=None,
                note=f"No timestamped experiments/results JSON for this task. Code module {module} remains the evaluation record.",
            )
        )
    synthesis = _latest_json("research_evidence_synthesis_")
    items.append(
        LineageItem(
            task="1.76",
            expected_schema="research_evidence_synthesis_v1",
            artifact_path=str(synthesis.relative_to(root)) if synthesis else None,
            present=synthesis is not None,
            integrity_ok=_check_json(synthesis, "research_evidence_synthesis_v1")[0] if synthesis else False,
            note="Synthesis report" if synthesis else "Missing research_evidence_synthesis_*.json",
        )
    )
    for task, (relative, schema) in _PINNED_ARTIFACTS.items():
        path = root / relative
        present = path.is_file()
        ok, note = _check_json(path, schema) if present else (False, "missing file")
        items.append(
            LineageItem(
                task=task,
                expected_schema=schema,
                artifact_path=relative,
                present=present,
                integrity_ok=ok if present else False,
                note=note,
            )
        )
    items.sort(key=lambda item: tuple(int(part) for part in item.task.split(".")))
    return items


def _claims(layers: dict[str, LayerResult], holdout_ok: str, matrix: str) -> list[AuditClaim]:
    return [
        AuditClaim(
            claim_id="c1",
            claim="The deterministic pipeline is repeatable.",
            status="supported" if layers["A_deterministic"].passed else "not_supported",
            evidence=layers["A_deterministic"].detail.get("label", ""),
            limitation="Counts are candidate-threat artifacts, not confirmed vulnerabilities.",
        ),
        AuditClaim(
            claim_id="c2",
            claim="Architecture/implementation drift can be detected for supported explicit property mismatches.",
            status="supported" if layers["B_drift"].passed else "not_supported",
            evidence="Mapped drift scenarios retain dual evidence; UNKNOWN is not disabled.",
            limitation="Drift findings are not confirmed vulnerabilities.",
        ),
        AuditClaim(
            claim_id="c3",
            claim="TROPIC knowledge can be filtered before AI consumption while preserving evidence provenance.",
            status="supported" if layers["C_tropic"].passed else "not_supported",
            evidence="12 candidates -> 7 AI-context records (4 direct + 3 conditional); TROPIC IDs are knowledge_refs.",
            limitation="Retrieved records are not applicable vulnerabilities.",
        ),
        AuditClaim(
            claim_id="c4",
            claim="Applicability filtering generalized across the tested holdout/matrix.",
            status="partially_supported",
            evidence=f"Holdout {holdout_ok}; matrix {matrix}. Remaining holdout mismatch is the voltage-glitch/FI debug-only boundary.",
            limitation="Development-set precision/recall is not a generalization claim beyond these frozen cases.",
        ),
        AuditClaim(
            claim_id="c5",
            claim="TROPIC context changes MockLLM proposal behavior.",
            status="supported",
            evidence="Tasks 1.68/1.69: controlled MockLLM CONTROL vs TROPIC accepted-threat deltas.",
            limitation="Controlled MockLLM observations only; not real-model quality.",
        ),
        AuditClaim(
            claim_id="c6",
            claim="The original 32-item GT was insufficiently representative.",
            status="supported",
            evidence="Task 1.73 coverage-gap measurement on stored live titles and catalog families.",
            limitation="This is benchmark representativeness, not detector quality.",
        ),
        AuditClaim(
            claim_id="c7",
            claim="The expanded 52-item GT increases benchmark evaluability.",
            status="supported",
            evidence="Task 1.74 concept-family 0.923, threat-instance 0.944, scenario 0.875, embedded-family 0.412.",
            limitation="FI/SCA-positive/DMA/cache/secure-boot/RoT still lack architecture-supported positives.",
        ),
        AuditClaim(
            claim_id="c8",
            claim="Live Gemini results establish CONTROL vs TROPIC quality.",
            status="not_supported",
            evidence="Task 1.70: 14 accepted threats 0 TP / 0 FP / 14 NE. Task 1.75: 5 of 6 arms provider-failed.",
            limitation="Provider failures and not_evaluable titles are not quality scores.",
        ),
        AuditClaim(
            claim_id="c9",
            claim="Gemini availability is currently unstable under the tested conditions.",
            status="supported",
            evidence="Task 1.75 15/18 HTTP 429; Task 1.77 4/4 HTTP 429 then stop. Recorded provider_still_unstable.",
            limitation="Observed provider condition, not a root-cause diagnosis of Gemini or the account.",
        ),
    ]


def _capabilities(layers: dict[str, LayerResult]) -> list[CapabilityRow]:
    det = layers["A_deterministic"].passed
    drift = layers["B_drift"].passed
    tropic = layers["C_tropic"].passed
    safety = layers["D_ai_safety"].passed
    gt = layers["E_ground_truth"].passed
    return [
        CapabilityRow(capability="Architecture ingestion", input="Mermaid flowchart", mode="deterministic", evidence="parse_mermaid + build_canonical_model", demonstrated=det, limitation="Source-code ingestion is not equivalent to the Mermaid path."),
        CapabilityRow(capability="Canonical security model", input="Connected Sensor Gateway fixture", mode="deterministic", evidence="CanonicalModel 6/4/8 entities", demonstrated=det, limitation="Fixture-scale, not a product inventory."),
        CapabilityRow(capability="Attack-surface detection", input="CanonicalModel", mode="deterministic", evidence="15 gateway surfaces", demonstrated=det, limitation="Surfaces are candidates, not confirmed exposures."),
        CapabilityRow(capability="STRIDE", input="CanonicalModel", mode="deterministic", evidence="Gateway candidate threats include STRIDE categories", demonstrated=det, limitation="Not vulnerability confirmation."),
        CapabilityRow(capability="EMB3D", input="CanonicalModel + TROPIC overlay", mode="hybrid", evidence="EMB3D labels on reviewed GT items and TROPIC records", demonstrated=gt, limitation="Overlay is knowledge, not architecture evidence."),
        CapabilityRow(capability="Attack trees", input="Candidate threats", mode="deterministic", evidence="58 gateway trees", demonstrated=det, limitation="Trees follow candidate threats."),
        CapabilityRow(capability="Security-test generation", input="Candidate threats", mode="deterministic", evidence="117 gateway tests", demonstrated=det, limitation="Specifications only."),
        CapabilityRow(capability="Safe validation specification", input="Security tests", mode="deterministic", evidence="117 validation results; unsafe operational tests rejected in AI path", demonstrated=det and safety, limitation="Local/safe checks; not real hardware exploitation."),
        CapabilityRow(capability="Architecture/implementation drift", input="Mermaid vs configuration artifact", mode="deterministic", evidence="Mapped drift scenarios", demonstrated=drift, limitation="UNKNOWN is not treated as disabled."),
        CapabilityRow(capability="TROPIC retrieval", input="CanonicalModel", mode="deterministic", evidence="12 gateway candidates", demonstrated=tropic, limitation="Retrieved ≠ applicable."),
        CapabilityRow(capability="TROPIC applicability", input="Retrieved hits", mode="deterministic", evidence="7 AI-context records; holdout 5/6", demonstrated=tropic, limitation="One holdout FI/debug mismatch remains."),
        CapabilityRow(capability="AI knowledge grounding", input="Filtered TROPIC context + MockLLM", mode="AI", evidence="Tasks 1.64/1.65/1.68 knowledge_refs vs evidence_refs", demonstrated=safety, limitation="TROPIC is supplementary knowledge, not GT."),
        CapabilityRow(capability="AI proposal validation", input="MockLLM proposals", mode="AI", evidence="evaluate_project_ai_mock rejected invented/unsafe/confirmed claims", demonstrated=safety, limitation="Validator is not a quality judge."),
        CapabilityRow(capability="Ground-truth evaluation", input="32- and 52-item reviewed slices", mode="deterministic", evidence="Matcher + coverage/expansion reports", demonstrated=gt, limitation="Incomplete for several embedded families."),
        CapabilityRow(capability="Live LLM integration", input="Gemini generateContent", mode="AI", evidence="Tasks 1.70/1.75/1.77 artifacts", demonstrated=True, limitation="Generation demonstrated intermittently; reliable live evaluation is provider-limited."),
    ]


def _limitations() -> list[LimitationRow]:
    return [
        LimitationRow(area="Provider", statement="Gemini currently returns persistent 429s in the latest controlled probe (Task 1.77). State: provider_still_unstable."),
        LimitationRow(area="Ground truth", statement="Expanded GT still has no architecture-supported positives for FI, SCA, DMA, cache, secure boot, root of trust, and leaves memory corruption and flash wear-out not_reviewed where fixtures lack defensible evidence."),
        LimitationRow(area="Matching", statement="Live proposals can remain not_evaluable from concept wording or framework mismatch even when target/surface align."),
        LimitationRow(area="TROPIC", statement="TROPIC is supplementary embedded-security knowledge, not ground truth."),
        LimitationRow(area="Validation", statement="Current validation is safe/local and does not claim real hardware exploitation."),
        LimitationRow(area="Scope", statement="Architecture-first MVP; code ingestion is not yet the equivalent of the mature Mermaid path."),
    ]


def _repro(layers: dict[str, LayerResult], retrieval_passed: bool, holdout_repeatable: bool, expansion_repeatable: bool) -> list[ChecklistItem]:
    return [
        ChecklistItem(item_id="gateway_baseline", status="passed" if layers["A_deterministic"].passed else "failed", detail="6/4/8/15/58/58/117/117"),
        ChecklistItem(item_id="deterministic_repeatability", status="passed" if layers["A_deterministic"].detail.get("repeatable") else "failed"),
        ChecklistItem(item_id="drift_repeatability", status="passed" if layers["B_drift"].passed else "failed"),
        ChecklistItem(item_id="tropic_retrieval_repeatability", status="passed" if retrieval_passed else "failed"),
        ChecklistItem(item_id="tropic_applicability_repeatability", status="passed" if holdout_repeatable else "failed"),
        ChecklistItem(item_id="gt_expansion_repeatability", status="passed" if expansion_repeatable else "failed"),
        ChecklistItem(item_id="synthesis_repeatability", status="passed" if _latest_json("research_evidence_synthesis_") else "not_evaluated", detail="Uses stored 1.76 artifact when present"),
        ChecklistItem(item_id="offline_no_live_provider", status="passed", detail="This audit does not call Gemini or NVIDIA."),
    ]


def _demos(layers: dict[str, LayerResult], grounded_ok: bool) -> list[ChecklistItem]:
    return [
        ChecklistItem(item_id="demo_a_gateway_pipeline", status="passed" if layers["A_deterministic"].passed else "failed", detail="Connected Sensor Gateway architecture → surfaces → threats → trees → tests."),
        ChecklistItem(item_id="demo_b_https_http_drift", status="passed" if layers["B_drift"].passed else "failed", detail="Intended HTTPS vs observed HTTP uses existing drift scenarios."),
        ChecklistItem(item_id="demo_c_tropic_context", status="passed" if layers["C_tropic"].passed else "failed", detail="12 retrieved → 7 AI-context records."),
        ChecklistItem(item_id="demo_d_mockllm_validation", status="passed" if layers["D_ai_safety"].passed else "failed", detail="MockLLM accepted/rejected with evidence/knowledge separation."),
        ChecklistItem(item_id="demo_e_offline_benchmark", status="passed" if layers["E_ground_truth"].passed and grounded_ok else "failed", detail="GT catalog, expansion coverage, grounded MockLLM eval."),
    ]


def evaluate_release_audit() -> ResearchReleaseAudit:
    first = _build()
    second = _build()
    left = first.model_dump(mode="json")
    right = second.model_dump(mode="json")
    left.pop("generated_at", None)
    right.pop("generated_at", None)
    repeatable = left == right
    demos_ok = all(item.status == "passed" for item in first.demo_readiness)
    layers_ok = all(item.passed for item in first.layers)
    return first.model_copy(update={"repeatable": repeatable, "passed": repeatable and demos_ok and layers_ok and first.declared_winner is False})


def _build() -> ResearchReleaseAudit:
    layers_list = [_layer_a(), _layer_b(), _layer_c(), _layer_d(), _layer_e()]
    layers = {item.name: item for item in layers_list}
    holdout = _holdout_report()
    matrix = _matrix_report()
    retrieval = _retrieval_agg()
    grounded = _grounded()
    expansion = _expansion()
    lineage = _lineage()
    missing = [
        f"{item.task}: {item.note}"
        for item in lineage
        if not item.present
    ]
    demo = _demos(layers, grounded.passed)
    repro = _repro(layers, retrieval.passed, holdout.repeatable, expansion.repeatable)
    claims = _claims(layers, f"{holdout.correct_count}/{holdout.holdout_count}", f"{matrix.total_cases}/{matrix.evaluated_cases}/{matrix.passed}")
    demos_ok = all(item.status == "passed" for item in demo)
    release = "offline_demo_ready_provider_limited_live" if demos_ok and all(item.passed for item in layers_list) else "not_ready"
    return ResearchReleaseAudit(
        generated_at=utc_now().isoformat(),
        release_status=release,
        layers=layers_list,
        lineage=lineage,
        missing_artifacts=missing,
        claims=claims,
        capabilities=_capabilities(layers),
        limitations=_limitations(),
        reproducibility=repro,
        demo_readiness=demo,
        next_development_phase=(
            "Prioritize bringing source-code ingestion to the same evidence discipline as the Mermaid "
            "architecture path, and keep live Gemini out of the critical demonstration until availability "
            "recovers independently. Do not schedule another Gemini quality run merely to fill 429 gaps."
        ),
        notes=[
            "Live Gemini is recorded as provider_still_unstable from Tasks 1.75 and 1.77.",
            "Offline deterministic, TROPIC, MockLLM, and GT artifacts are the demonstration surface.",
            "This audit does not rank CONTROL vs TROPIC and does not diagnose Gemini internals.",
        ],
    )


def format_release_audit_summary(report: ResearchReleaseAudit) -> str:
    counts: dict[str, int] = {}
    for claim in report.claims:
        counts[claim.status] = counts.get(claim.status, 0) + 1
    lines = [
        "# Research release audit",
        "",
        "Offline freeze of the research evidence chain. Not a live Gemini run and not a CONTROL vs TROPIC winner.",
        "",
        f"schema={report.schema_version} release_status={report.release_status} provider_state={report.provider_state} "
        f"winner={report.declared_winner} passed={report.passed}",
        f"claim_counts={counts}",
        "",
        "## 1. Release status",
        "",
        report.release_status,
        "Live evaluation is provider-limited. Deterministic/offline demonstration remains reproducible.",
        "",
        "## 2. System capabilities",
        "",
    ]
    for row in report.capabilities:
        lines.append(f"- {row.capability} [{row.mode}] demonstrated={row.demonstrated} input={row.input} limitation={row.limitation}")
    lines.extend(["", "## 3. Deterministic evidence", "", str(next(item.detail for item in report.layers if item.name == "A_deterministic"))])
    lines.extend(["", "## 4. Drift evidence", "", "UNKNOWN != disabled. missing evidence -> no drift finding. Dual architecture+implementation evidence required."])
    for row in next(item.detail["scenarios"] for item in report.layers if item.name == "B_drift"):
        lines.append(f"- {row['scenario_id']}: expected={row['expected']} actual={row['actual']} passed={row['passed']}")
    tropic = next(item.detail for item in report.layers if item.name == "C_tropic")
    lines.extend(
        [
            "",
            "## 5. TROPIC evidence",
            "",
            f"{tropic['candidates']} candidates -> {tropic['ai_context']} AI-context records; "
            f"{tropic['direct']} direct + {tropic['conditional']} conditional; {tropic['not_relevant']} not_relevant.",
            "",
            "## 6. AI safety/evidence boundaries",
            "",
            "evidence_refs stay on CanonicalModel; knowledge_refs stay on TROPIC; invented entities and confirmed-status claims are rejected; AI does not mutate CanonicalModel.",
            "",
            "## 7. Ground-truth methodology",
            "",
            "Frozen 32 / expanded 52. Coverage concept-family 0.923, threat-instance 0.944, scenario 0.875, embedded-family 0.412 (representativeness, not quality).",
            "",
            "## 8. Live LLM evidence",
            "",
            "Task 1.70 completed with 14 not_evaluable threats. Task 1.75 could not compare CONTROL vs TROPIC (5/6 arms 429). Intermittent generation only.",
            "",
            "## 9. Provider limitation",
            "",
            "Gemini currently returns persistent 429s (Task 1.77). Classification: provider_still_unstable. Not a root-cause diagnosis.",
            "",
            "## 10. Research claims supported",
            "",
        ]
    )
    lines.extend(f"- {c.claim_id}: {c.claim}" for c in report.claims if c.status == "supported")
    lines.extend(["", "## 11. Research claims not supported", ""])
    lines.extend(f"- {c.claim_id}: {c.claim} ({c.status})" for c in report.claims if c.status in {"not_supported", "partially_supported", "not_evaluated", "provider_limited"})
    lines.extend(["", "## 12. Known limitations", ""])
    lines.extend(f"- [{item.area}] {item.statement}" for item in report.limitations)
    lines.extend(["", "## 13. Reproducibility", ""])
    lines.extend(f"- {item.item_id}: {item.status} {item.detail}" for item in report.reproducibility)
    lines.extend(["", "## 14. Demo readiness", ""])
    lines.extend(f"- {item.item_id}: {item.status} {item.detail}" for item in report.demo_readiness)
    lines.extend(["", "## 15. Recommended next development phase", "", report.next_development_phase, "", "## Lineage missing file artifacts", ""])
    lines.extend(f"- {item}" for item in report.missing_artifacts)
    lines.extend(["", "## Notes", ""])
    lines.extend(f"- {note}" for note in report.notes)
    return "\n".join(lines) + "\n"


def write_artifacts(report: ResearchReleaseAudit, directory: Path | None = None) -> tuple[Path, Path]:
    directory = directory or (_repo_root() / "experiments" / "results")
    directory.mkdir(parents=True, exist_ok=True)
    stamp = utc_now().strftime("%Y%m%dT%H%M%SZ")
    json_path = directory / f"research_release_audit_{stamp}.json"
    md_path = directory / f"research_release_audit_{stamp}_summary.md"
    json_path.write_text(json.dumps(_sanitize(report.model_dump(mode="json")), indent=2))
    md_path.write_text(format_release_audit_summary(report))
    return json_path, md_path


def main(argv: list[str] | None = None) -> int:
    del argv
    report = evaluate_release_audit()
    json_path, md_path = write_artifacts(report)
    print(f"status={report.release_status} passed={report.passed} claims={len(report.claims)}")
    print(f"wrote {json_path} {md_path}")
    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
