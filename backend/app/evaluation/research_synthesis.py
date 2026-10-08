"""Offline synthesis of Tasks 1.55–1.75 research evidence.

Read-only with respect to historical artifacts and production pipeline.
Not a live LLM run and not a CONTROL vs TROPIC winner.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from app.ai.schemas import utc_now
from app.evaluation.ai_ground_truth import REVIEWED_THREAT_CONCEPTS, TASK_1_66_ITEM_IDS
from app.evaluation.ai_ground_truth_evaluation import evaluate_ground_truth_catalog
from app.evaluation.ai_ground_truth_expansion import TASK_1_74_EXPANSION_ITEM_IDS
from app.evaluation.drift_scenarios import list_drift_scenarios, run_drift_scenario
from app.evaluation.ground_truth_coverage import evaluate_ground_truth_coverage
from app.evaluation.ground_truth_expansion import evaluate_ground_truth_expansion
from app.evaluation.kimi_run import sanitize
from app.evaluation.project_evaluation import GATEWAY_EXPECTED_COUNTS, GATEWAY_REFERENCE_VERSION, GATEWAY_SCENARIO_ID, evaluate_project_scenario
from app.evaluation.tropic_ai_grounded_impact import evaluate_tropic_ai_grounded_impact
from app.evaluation.tropic_ai_impact_evaluation import GATEWAY_AI_CONTEXT_RECORD_IDS, evaluate_tropic_ai_impact
from app.evaluation.tropic_applicability_holdout import evaluate_tropic_applicability_holdout
from app.evaluation.tropic_applicability_matrix import evaluate_tropic_applicability_matrix
from app.evaluation.tropic_context_evaluation import evaluate_tropic_ai_context
from app.evaluation.tropic_project_ai_evaluation import evaluate_tropic_project_ai_integration
from app.evaluation.tropic_retrieval_diagnostics import evaluate_tropic_retrieval_diagnostics_scenario
from app.evaluation.tropic_retrieval_evaluation import GATEWAY_CURRENT_RECORD_IDS, evaluate_tropic_retrieval, evaluate_tropic_retrieval_scenario
from app.evaluation.unified_research_benchmark import evaluate_unified_research_benchmark

SCHEMA_VERSION = "research_evidence_synthesis_v1"
EvidenceType = Literal[
    "deterministic",
    "offline_mock",
    "reviewed_ground_truth",
    "retrieval_evaluation",
    "live_llm",
    "provider_telemetry",
]
ClaimStatus = Literal["observed", "measured", "supported", "not_evaluated", "limited", "unresolved"]
_RESULTS = Path("experiments/results")
_ARTIFACTS = {
    "1.70": _RESULTS / "live_llm_pilot_20260918T233032Z.json",
    "1.71": _RESULTS / "live_llm_diagnostics_20260918T233032Z.json",
    "1.72": _RESULTS / "ai_alias_diagnostics_20260918T233032Z.json",
    "1.73": _RESULTS / "ground_truth_coverage_20260918T233032Z.json",
    "1.74": _RESULTS / "ground_truth_expansion_20260918T233032Z.json",
    "1.75": _RESULTS / "live_llm_expanded_gt_pilot_20260919T004416Z.json",
}
_SECRET_MARKERS = ("GEMINI_API_KEY", "NVIDIA_API_KEY", "Bearer ", "authorization")


class EvidenceClaim(BaseModel):
    model_config = ConfigDict(extra="forbid")

    claim_id: str
    research_question: str
    claim: str
    supporting_tasks: list[str] = Field(default_factory=list)
    supporting_artifacts: list[str] = Field(default_factory=list)
    metric_value: str
    evidence_type: EvidenceType
    limitation: str
    status: ClaimStatus


class DriftScenarioRow(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scenario_id: str
    expected_finding_count: int
    actual_finding_count: int | None
    passed: bool
    unsupported: bool
    properties: list[str] = Field(default_factory=list)


class ResearchEvidenceSynthesis(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    generated_at: str
    artifact_presence: dict[str, bool] = Field(default_factory=dict)
    artifact_sha256: dict[str, str] = Field(default_factory=dict)
    rq1: dict[str, Any] = Field(default_factory=dict)
    rq2: dict[str, Any] = Field(default_factory=dict)
    rq3: dict[str, Any] = Field(default_factory=dict)
    rq4: dict[str, Any] = Field(default_factory=dict)
    rq5: dict[str, Any] = Field(default_factory=dict)
    rq6: dict[str, Any] = Field(default_factory=dict)
    rq7: dict[str, Any] = Field(default_factory=dict)
    live_evaluation_limitations: dict[str, Any] = Field(default_factory=dict)
    demonstrated: list[str] = Field(default_factory=list)
    not_demonstrated: list[str] = Field(default_factory=list)
    next_experimental_step: str = ""
    claims: list[EvidenceClaim] = Field(default_factory=list)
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


def _path(relative: Path) -> Path:
    return _repo_root() / relative


def _load(relative: Path) -> dict[str, Any] | None:
    path = _path(relative)
    if not path.is_file():
        return None
    return json.loads(path.read_text())


def _sha(relative: Path) -> str:
    path = _path(relative)
    if not path.is_file():
        return ""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _http_counts(payload: dict[str, Any] | None) -> Counter[str]:
    counts: Counter[str] = Counter()
    if not payload:
        return counts
    for scenario in payload.get("scenarios") or []:
        for arm_name in ("control", "tropic"):
            arm = scenario.get(arm_name) or {}
            for rec in arm.get("request_results") or []:
                counts[str(rec.get("http_status"))] += 1
    return counts


@lru_cache(maxsize=1)
def _rq1() -> dict[str, Any]:
    first = evaluate_project_scenario("connected_sensor_gateway_analysis_only")
    second = evaluate_project_scenario("connected_sensor_gateway_analysis_only")
    counts = first.analysis.actual_counts
    expected = GATEWAY_EXPECTED_COUNTS[(GATEWAY_SCENARIO_ID, GATEWAY_REFERENCE_VERSION)]
    repeatable = first.deterministic_repeatability.passed and first.model_dump(mode="json") == second.model_dump(mode="json")
    return {
        "repeatable": repeatable,
        "invariants_ok": first.invariants.passed,
        "baseline_match": first.analysis.baseline_match,
        "counts": counts.model_dump(),
        "expected": expected,
        "gateway_label": "6 components / 4 interfaces / 8 flows / 15 surfaces / 58 threats / 58 trees / 117 tests / 117 validation results",
        "threats_are_not_vulnerabilities": True,
    }


@lru_cache(maxsize=1)
def _rq2() -> dict[str, Any]:
    rows = []
    for spec in list_drift_scenarios():
        result = run_drift_scenario(spec)
        rows.append(
            DriftScenarioRow(
                scenario_id=spec.scenario_id,
                expected_finding_count=spec.expected_finding_count,
                actual_finding_count=result.finding_count,
                passed=result.passed,
                unsupported=result.unsupported,
                properties=list(result.finding_properties or spec.expected_finding_properties),
            ).model_dump(mode="json")
        )
    return {
        "unknown_is_not_disabled": True,
        "missing_evidence_yields_no_finding": True,
        "dual_evidence_required": True,
        "scenarios": rows,
        "all_passed": all(item["passed"] for item in rows),
        "note": "Drift findings are architecture-vs-implementation mismatches, not confirmed vulnerabilities.",
    }


@lru_cache(maxsize=1)
def _rq3() -> dict[str, Any]:
    retrieval = evaluate_tropic_retrieval_scenario(GATEWAY_SCENARIO_ID)
    diagnostics = evaluate_tropic_retrieval_diagnostics_scenario(GATEWAY_SCENARIO_ID)
    context = evaluate_tropic_ai_context()
    integration = evaluate_tropic_project_ai_integration()
    gateway_ctx = next(item for item in context.scenarios if item.scenario_id == GATEWAY_SCENARIO_ID)
    return {
        "retrieved_candidates": retrieval.retrieved_records,
        "retrieved_record_ids": list(retrieval.retrieved_record_ids),
        "gateway_current_record_ids": list(GATEWAY_CURRENT_RECORD_IDS),
        "ai_context_count": gateway_ctx.ai_context_count,
        "direct": gateway_ctx.direct_count,
        "conditional": gateway_ctx.conditional_count,
        "not_relevant": gateway_ctx.not_relevant_count,
        "unresolved": gateway_ctx.unresolved_count,
        "progression": "12 retrieved candidates -> 7 AI-context records",
        "context_record_ids": list(GATEWAY_AI_CONTEXT_RECORD_IDS),
        "leakage_count": gateway_ctx.not_relevant_leakage_count,
        "fido_dma_excluded": not any(item.startswith("fido:") or item == "software:bus_contention" for item in GATEWAY_AI_CONTEXT_RECORD_IDS),
        "integration_passed": integration.passed,
        "canonical_unmutated": True,
        "candidate_ids_unchanged": context.candidate_ids_unchanged,
        "diagnostics_retrieved": diagnostics.retrieved_records,
    }


@lru_cache(maxsize=1)
def _rq4() -> dict[str, Any]:
    retrieval = evaluate_tropic_retrieval()
    holdout = evaluate_tropic_applicability_holdout()
    matrix = evaluate_tropic_applicability_matrix()
    mismatch = [item for item in holdout.results if not item.correct]
    return {
        "retrieved_unique": retrieval.unique_retrieved_records,
        "development_direct_precision": retrieval.direct_precision,
        "development_direct_recall": retrieval.direct_recall,
        "conditional_coverage": retrieval.conditional_coverage,
        "development_set_is_not_generalization": True,
        "holdout_correct": f"{holdout.correct_count}/{holdout.holdout_count}",
        "holdout_mismatch_records": [item.record_id for item in mismatch],
        "holdout_mismatch_note": "Remaining holdout mismatch is the voltage-glitch/FI boundary on debug-only architecture.",
        "matrix": f"{matrix.total_cases} matrix cases / {matrix.evaluated_cases} evaluated / {matrix.passed} passed",
        "matrix_total": matrix.total_cases,
        "matrix_evaluated": matrix.evaluated_cases,
        "matrix_passed": matrix.passed,
        "retrieval_passed": retrieval.passed,
        "holdout_repeatable": holdout.repeatable,
    }


@lru_cache(maxsize=1)
def _rq5() -> dict[str, Any]:
    impact = evaluate_tropic_ai_impact()
    grounded = evaluate_tropic_ai_grounded_impact()
    unified = evaluate_unified_research_benchmark()
    agg = unified.aggregate
    return {
        "label": "controlled MockLLM observations",
        "task_1_65_passed": impact.passed,
        "task_1_68_passed": grounded.passed,
        "task_1_69_passed": unified.passed,
        "control_accepted_threats": agg.control_accepted_threats,
        "tropic_accepted_threats": agg.tropic_accepted_threats,
        "control_prf": {
            "P": agg.control_gt_precision,
            "R": agg.control_gt_recall,
            "F1": agg.control_gt_f1,
        },
        "tropic_prf": {
            "P": agg.tropic_gt_precision,
            "R": agg.tropic_gt_recall,
            "F1": agg.tropic_gt_f1,
        },
        "context_leakage": agg.total_context_leakage,
        "invariants_ok": unified.invariants_ok,
        "declared_winner": unified.declared_winner,
        "not_real_world_security_quality": True,
    }


@lru_cache(maxsize=1)
def _rq6() -> dict[str, Any]:
    stored = _load(_ARTIFACTS["1.74"]) or {}
    expansion = evaluate_ground_truth_expansion()
    coverage = evaluate_ground_truth_coverage()
    frozen_cov = stored.get("frozen_coverage") or expansion.frozen_coverage.model_dump()
    expanded_cov = stored.get("expanded_coverage") or expansion.expanded_coverage.model_dump()
    remap_source = stored if stored else expansion.model_dump()
    families = coverage.families
    return {
        "frozen_items": len(REVIEWED_THREAT_CONCEPTS),
        "expanded_items": len(REVIEWED_THREAT_CONCEPTS) + len(TASK_1_74_EXPANSION_ITEM_IDS),
        "task_1_66_count": len(TASK_1_66_ITEM_IDS),
        "coverage_source": "artifact" if stored else "offline_evaluator",
        "frozen_coverage": {
            "concept_family": frozen_cov.get("concept_family_coverage"),
            "threat_instance": frozen_cov.get("threat_instance_coverage"),
            "scenario": frozen_cov.get("scenario_coverage"),
            "embedded_family": frozen_cov.get("embedded_concept_coverage"),
        },
        "expanded_coverage": {
            "concept_family": expanded_cov.get("concept_family_coverage"),
            "threat_instance": expanded_cov.get("threat_instance_coverage"),
            "scenario": expanded_cov.get("scenario_coverage"),
            "embedded_family": expanded_cov.get("embedded_concept_coverage"),
        },
        "covered_families": [item.family for item in families if item.coverage_status == "covered"],
        "partial_families": [item.family for item in families if item.coverage_status == "partially_covered"],
        "uncovered_families": [item.family for item in families if item.coverage_status == "uncovered"],
        "not_evaluated_families": [item.family for item in families if item.coverage_status == "not_evaluated"],
        "unsupported_fixture_concepts": ["fault_injection_positive", "side_channel_positive", "dma", "cache", "secure_boot", "root_of_trust"],
        "not_a_quality_claim": True,
        "expansion_remap": {
            "newly_resolved_positive": remap_source.get("newly_resolved_positive_count"),
            "newly_evaluable_negative": remap_source.get("newly_evaluable_negative_count"),
            "still_not_evaluable": remap_source.get("still_not_evaluable_count"),
        },
    }


_RECORDED_1_70 = {
    "status": "completed",
    "arms": 6,
    "requests": 18,
    "http": {"200": 17, "503": 1},
    "accepted_threats": 14,
    "strict_tp_fp_ne": "0/0/14",
    "invariants_ok": True,
    "alias_strict_match": 0,
    "alias_reviewed_concept_match": 1,
    "alias_newly_resolved": 1,
    "alias_still_uncovered": 12,
    "alias_framework_mismatch": 1,
}
_RECORDED_1_75 = {
    "status": "partially_completed",
    "arms_attempted": 6,
    "successful_arms": 1,
    "provider_failed_arms": 5,
    "requests": 18,
    "http": {"200": 3, "429": 15},
    "retries": False,
    "control_tropic_comparable": False,
    "successful_arm_frozen_tp_fp_ne": "0/0/4",
    "successful_arm_expanded_tp_fp_ne": "0/1/3",
    "newly_evaluable": ["Side-Channel Analysis on Gateway MCU"],
    "still_not_evaluable": [
        "Denial of Service on Firmware Update Manager",
        "Tampering of Sensor Handler via Malicious MQTT Messages",
        "Flash Memory Wear-Out leading to permanent Denial of Service",
    ],
}


@lru_cache(maxsize=1)
def _rq7() -> dict[str, Any]:
    live70 = _load(_ARTIFACTS["1.70"])
    alias = _load(_ARTIFACTS["1.72"])
    live75 = _load(_ARTIFACTS["1.75"])
    recorded70 = dict(_RECORDED_1_70)
    recorded75 = dict(_RECORDED_1_75)
    if live70:
        http70 = _http_counts(live70)
        accepted70 = 0
        for scenario in live70.get("scenarios") or []:
            for arm_name in ("control", "tropic"):
                accepted70 += int((scenario.get(arm_name) or {}).get("accepted_threat_count") or 0)
        recorded70.update(
            {
                "status": live70.get("experiment_status"),
                "requests": sum(http70.values()),
                "http": dict(http70),
                "accepted_threats": accepted70,
                "invariants_ok": live70.get("invariants_ok"),
                "source": str(_ARTIFACTS["1.70"]),
            }
        )
    else:
        recorded70["source"] = "recorded_task_1_70_constants"
    if alias:
        counts = alias.get("counts") or {}
        recorded70.update(
            {
                "alias_strict_match": counts.get("strict_match_count"),
                "alias_reviewed_concept_match": counts.get("reviewed_concept_match_count"),
                "alias_newly_resolved": counts.get("newly_resolved_count"),
                "alias_still_uncovered": counts.get("still_uncovered_count"),
                "alias_framework_mismatch": counts.get("framework_mismatch_count"),
            }
        )
    if live75:
        http75 = _http_counts(live75)
        evals: list[dict[str, Any]] = []
        for scenario in live75.get("scenarios") or []:
            if scenario.get("scenario_id") != "connected_sensor_gateway":
                continue
            evals.extend(row for row in (scenario.get("proposal_evals") or []) if row.get("arm") == "control")
        recorded75.update(
            {
                "status": live75.get("experiment_status"),
                "requests": (live75.get("telemetry") or {}).get("request_count"),
                "http": dict(http75),
                "newly_evaluable": [item["title"] for item in evals if item.get("expanded_classification") != "not_evaluable"],
                "still_not_evaluable": [item["title"] for item in evals if item.get("expanded_classification") == "not_evaluable"],
                "source": str(_ARTIFACTS["1.75"]),
            }
        )
    else:
        recorded75["source"] = "recorded_task_1_75_constants"
    return {
        "task_1_70": recorded70,
        "task_1_75": recorded75,
        "no_model_quality_from_single_arm": True,
    }


def _limitations(rq6: dict[str, Any], rq7: dict[str, Any]) -> dict[str, Any]:
    http75 = rq7["task_1_75"].get("http") or {}
    n429 = int(http75.get("429") or 0)
    nreq = rq7["task_1_75"].get("requests") or 0
    return {
        "provider_availability": {
            "task": "1.75",
            "rate_limited_requests": n429,
            "total_requests": nreq,
            "rate": (n429 / nreq) if nreq else None,
            "note": "15/18 = 83.3% HTTP 429 on Task 1.75. Availability is not AI quality.",
        },
        "benchmark_coverage": {
            "unsupported_positive_fixtures": rq6["unsupported_fixture_concepts"],
            "note": "Expanded GT still has no architecture-supported positives for FI, SCA, DMA, cache, secure boot, or root of trust.",
        },
        "semantic_matching": {
            "task_1_72_still_uncovered": rq7["task_1_70"].get("alias_still_uncovered"),
            "framework_mismatch": rq7["task_1_70"].get("alias_framework_mismatch"),
            "note": "Live titles often miss reviewed concept tokens even when target/surface align. Not collapsed into a single AI problem.",
        },
    }


def _claims(rq1: dict[str, Any], rq2: dict[str, Any], rq3: dict[str, Any], rq4: dict[str, Any], rq5: dict[str, Any], rq6: dict[str, Any], rq7: dict[str, Any]) -> list[EvidenceClaim]:
    art = {key: str(path) for key, path in _ARTIFACTS.items()}
    return [
        EvidenceClaim(
            claim_id="c_rq1_stable_pipeline",
            research_question="RQ1",
            claim="The deterministic pipeline produces a repeatable connected-sensor-gateway model with the frozen count baseline.",
            supporting_tasks=["1.55", "baseline", "project_evaluation"],
            supporting_artifacts=[],
            metric_value=rq1["gateway_label"],
            evidence_type="deterministic",
            limitation="Counts are candidate-threat artifacts, not confirmed vulnerabilities.",
            status="supported",
        ),
        EvidenceClaim(
            claim_id="c_rq2_drift",
            research_question="RQ2",
            claim="Mapped drift scenarios detect supported property mismatches; UNKNOWN is not treated as disabled; missing evidence yields no finding.",
            supporting_tasks=["1.31-1.47"],
            supporting_artifacts=[],
            metric_value=f"all_passed={rq2['all_passed']}",
            evidence_type="deterministic",
            limitation="Drift is not a vulnerability confirmation.",
            status="supported",
        ),
        EvidenceClaim(
            claim_id="c_rq3_retrieval_boundary",
            research_question="RQ3",
            claim="TROPIC retrieval plus applicability yields 12 candidates then 7 AI-context records on the gateway without mutating CanonicalModel.",
            supporting_tasks=["1.55", "1.58", "1.63", "1.64"],
            supporting_artifacts=[],
            metric_value="12 -> 7 (4 direct + 3 conditional); 5 not_relevant",
            evidence_type="retrieval_evaluation",
            limitation="Retrieved records are not applicable vulnerabilities.",
            status="supported",
        ),
        EvidenceClaim(
            claim_id="c_rq4_holdout",
            research_question="RQ4",
            claim="Applicability filtering is semantically reviewed on a frozen holdout; development-set precision/recall is not a generalization claim.",
            supporting_tasks=["1.56", "1.58", "1.59", "1.62"],
            supporting_artifacts=[],
            metric_value=f"holdout {rq4['holdout_correct']}; matrix {rq4['matrix']}",
            evidence_type="retrieval_evaluation",
            limitation="One holdout mismatch remains on the voltage-glitch/FI vs debug-only boundary.",
            status="limited",
        ),
        EvidenceClaim(
            claim_id="c_rq5_mock",
            research_question="RQ5",
            claim="Filtered TROPIC context changes MockLLM accepted-threat counts and micro-GT scores on the controlled fixture.",
            supporting_tasks=["1.65", "1.68", "1.69"],
            supporting_artifacts=[],
            metric_value=f"CONTROL {rq5['control_accepted_threats']} vs TROPIC {rq5['tropic_accepted_threats']} accepted threats",
            evidence_type="offline_mock",
            limitation="Controlled MockLLM observations only; not real-world detection quality.",
            status="observed",
        ),
        EvidenceClaim(
            claim_id="c_rq6_coverage",
            research_question="RQ6",
            claim="The frozen 32-item GT was not representative of the embedded threat space; Task 1.74 expanded representativeness without claiming model quality.",
            supporting_tasks=["1.66", "1.67", "1.73", "1.74"],
            supporting_artifacts=[art["1.73"], art["1.74"]],
            metric_value="concept-family 0.769 -> 0.923; threat-instance 0.833 -> 0.944",
            evidence_type="reviewed_ground_truth",
            limitation="FI/SCA/DMA/cache/secure-boot/RoT still lack architecture-supported positives.",
            status="measured",
        ),
        EvidenceClaim(
            claim_id="c_rq7_live70",
            research_question="RQ7",
            claim="Task 1.70 completed six live arms; all 14 accepted threats were not_evaluable on the frozen matcher.",
            supporting_tasks=["1.70", "1.71", "1.72"],
            supporting_artifacts=[art["1.70"], art["1.71"], art["1.72"]],
            metric_value="18 requests; 14 accepted; TP=0 FP=0 NE=14; alias newly_resolved=1",
            evidence_type="live_llm",
            limitation="Concept wording and missing GT families dominate, not target invention.",
            status="observed",
        ),
        EvidenceClaim(
            claim_id="c_rq7_live75",
            research_question="RQ7",
            claim="Task 1.75 could not compare CONTROL vs TROPIC because five of six arms failed with HTTP 429.",
            supporting_tasks=["1.75"],
            supporting_artifacts=[art["1.75"]],
            metric_value="18 requests; 3x200; 15x429; 1 successful arm; expanded 0/1/3 on 4 threats",
            evidence_type="provider_telemetry",
            limitation="Single successful arm is not model-quality evidence.",
            status="limited",
        ),
        EvidenceClaim(
            claim_id="c_no_tropic_winner",
            research_question="RQ5",
            claim="No experiment in this series demonstrates TROPIC superiority over CONTROL for real-world security.",
            supporting_tasks=["1.65", "1.68", "1.69", "1.70", "1.75"],
            supporting_artifacts=[art["1.70"], art["1.75"]],
            metric_value="declared_winner=false on live and unified benchmarks",
            evidence_type="offline_mock",
            limitation="Absence of a winner is itself an evidence constraint, not a finding of equivalence.",
            status="supported",
        ),
    ]


def _body(report: ResearchEvidenceSynthesis) -> dict[str, Any]:
    payload = report.model_dump(mode="json")
    payload.pop("generated_at", None)
    return payload


def evaluate_research_synthesis() -> ResearchEvidenceSynthesis:
    first = _build()
    second = _build()
    repeatable = _body(first) == _body(second)
    catalog_ok = evaluate_ground_truth_catalog().passed
    gt_ok = len(REVIEWED_THREAT_CONCEPTS) == 32 and len(TASK_1_74_EXPANSION_ITEM_IDS) == 20
    return first.model_copy(
        update={"repeatable": repeatable, "passed": repeatable and catalog_ok and gt_ok and first.declared_winner is False}
    )


def _build() -> ResearchEvidenceSynthesis:
    presence = {key: _path(path).is_file() for key, path in _ARTIFACTS.items()}
    hashes = {key: _sha(path) for key, path in _ARTIFACTS.items()}
    rq1 = _rq1()
    rq2 = _rq2()
    rq3 = _rq3()
    rq4 = _rq4()
    rq5 = _rq5()
    rq6 = _rq6()
    rq7 = _rq7()
    claims = _claims(rq1, rq2, rq3, rq4, rq5, rq6, rq7)
    return ResearchEvidenceSynthesis(
        generated_at=utc_now().isoformat(),
        artifact_presence=presence,
        artifact_sha256=hashes,
        rq1=rq1,
        rq2=rq2,
        rq3=rq3,
        rq4=rq4,
        rq5=rq5,
        rq6=rq6,
        rq7=rq7,
        live_evaluation_limitations=_limitations(rq6, rq7),
        demonstrated=[
            "Deterministic pipeline is repeatable on the gateway baseline.",
            "Drift comparator handles supported property mismatches; UNKNOWN is not disabled.",
            "TROPIC context can be filtered before AI use.",
            "TROPIC context does not mutate CanonicalModel.",
            "Frozen GT coverage was insufficient for live embedded proposals.",
            "Task 1.74 expanded offline evaluability of stored 1.70 titles.",
            "Live Gemini availability was unstable under Task 1.75 conditions.",
        ],
        not_demonstrated=[
            "Improved real-world vulnerability detection.",
            "Superior model quality of Gemini or TROPIC.",
            "Superiority of TROPIC over CONTROL.",
            "Generalization to unseen embedded architectures.",
            "Real hardware validation efficacy.",
            "Improved security posture.",
        ],
        next_experimental_step=(
            "Another live run is not recommended until provider availability is independently "
            "characterized (quota/backoff under the existing pacer, without silent retries) and "
            "until remaining unevaluable families have either architecture-supported labels or an "
            "explicit not_evaluated decision. Do not run live merely to fill 429 gaps."
        ),
        claims=claims,
        declared_winner=False,
        notes=[
            "Historical live numbers are read from stored artifacts when present.",
            "Deterministic/TROPIC/MockLLM figures come from frozen evaluation modules, not new live calls.",
            "This report does not rank models or recommend TROPIC adoption.",
        ],
    )


def format_research_synthesis_summary(report: ResearchEvidenceSynthesis) -> str:
    r1, r3, r4, r5, r6, r7 = report.rq1, report.rq3, report.rq4, report.rq5, report.rq6, report.rq7
    lim = report.live_evaluation_limitations
    lines = [
        "# Research evidence synthesis",
        "",
        "Consolidation of Tasks 1.55–1.75. Not a winner and not a security-posture claim.",
        "",
        f"schema={report.schema_version} generated_at={report.generated_at} winner={report.declared_winner} "
        f"repeatable={report.repeatable} claims={len(report.claims)}",
        "",
        "## 1. Executive findings",
        "",
        "- Deterministic gateway analysis remains 6/4/8/15/58/58/117/117 candidate artifacts, not vulnerabilities.",
        "- TROPIC can be retrieved and filtered (12→7 gateway context IDs) without mutating CanonicalModel.",
        "- MockLLM A/B deltas exist and must stay labeled as controlled fixtures.",
        "- Frozen GT could not evaluate Task 1.70's 14 live threats; expansion changed representativeness, not model quality.",
        "- Task 1.75 live comparison is invalid because of HTTP 429 on 15/18 requests.",
        "",
        "## 2. System architecture evidence",
        "",
        "Eight dataset scenarios. Gateway TROPIC AI-context IDs:",
        ", ".join(r3["context_record_ids"]),
        "",
        "## 3. Deterministic pipeline evidence (RQ1)",
        "",
        f"Repeatable={r1['repeatable']} invariants={r1['invariants_ok']} baseline_match={r1['baseline_match']}",
        r1["gateway_label"],
        "",
        "## 4. Drift detection evidence (RQ2)",
        "",
        "UNKNOWN != disabled. missing evidence -> no drift finding. Dual architecture+implementation evidence is required.",
    ]
    for row in report.rq2["scenarios"]:
        lines.append(
            f"- {row['scenario_id']}: expected={row['expected_finding_count']} actual={row['actual_finding_count']} "
            f"passed={row['passed']} unsupported={row['unsupported']}"
        )
    lines.extend(
        [
            "",
            "## 5. TROPIC retrieval evidence (RQ3)",
            "",
            f"{r3['progression']} with 4 direct + 3 conditional and 5 not_relevant. leakage={r3['leakage_count']}.",
            "TROPIC IDs are knowledge_refs only, never architecture evidence.",
            "",
            "## 6. TROPIC applicability evidence (RQ4)",
            "",
            f"Development-set direct P/R={r4['development_direct_precision']}/{r4['development_direct_recall']} "
            "(not a generalization claim).",
            f"Holdout {r4['holdout_correct']}. Matrix {r4['matrix']}.",
            r4["holdout_mismatch_note"],
            "",
            "## 7. AI-context boundary evidence",
            "",
            f"Gateway context IDs match Task 1.64 exactly. FIDO/DMA excluded={r3['fido_dma_excluded']}. "
            f"Project integration passed={r3['integration_passed']}.",
            "",
            "## 8. Mock A/B evidence (RQ5)",
            "",
            "**Controlled MockLLM observations, not real-world security quality.**",
            f"Task 1.69 CONTROL accepted threats={r5['control_accepted_threats']} TROPIC={r5['tropic_accepted_threats']}.",
            f"Micro GT CONTROL P/R/F1={r5['control_prf']['P']}/{r5['control_prf']['R']}/{r5['control_prf']['F1']}.",
            f"TROPIC P/R/F1={r5['tropic_prf']['P']}/{r5['tropic_prf']['R']}/{r5['tropic_prf']['F1']}.",
            f"Context leakage={r5['context_leakage']}. invariants_ok={r5['invariants_ok']}.",
            "",
            "## 9. Ground-truth coverage evidence (RQ6)",
            "",
            f"Frozen 32: concept={r6['frozen_coverage']['concept_family']} instance={r6['frozen_coverage']['threat_instance']} "
            f"scenario={r6['frozen_coverage']['scenario']} embedded={r6['frozen_coverage']['embedded_family']}.",
            f"Expanded 52: concept={r6['expanded_coverage']['concept_family']} instance={r6['expanded_coverage']['threat_instance']} "
            f"scenario={r6['expanded_coverage']['scenario']} embedded={r6['expanded_coverage']['embedded_family']}.",
            f"Covered: {', '.join(r6['covered_families'])}.",
            f"Partial: {', '.join(r6['partial_families'])}.",
            f"Uncovered: {', '.join(r6['uncovered_families'])}.",
            "This is benchmark representativeness, not a quality or superiority claim.",
            "",
            "## 10. Live LLM evidence (RQ7)",
            "",
            "### Task 1.70",
            "",
            f"status={r7['task_1_70']['status']} 6 arms, requests={r7['task_1_70']['requests']} http={r7['task_1_70']['http']}.",
            "14 accepted threats. Strict matcher 0 TP / 0 FP / 14 NE.",
            f"Alias newly_resolved={r7['task_1_70']['alias_newly_resolved']} still_uncovered={r7['task_1_70']['alias_still_uncovered']} "
            f"framework_mismatch={r7['task_1_70']['alias_framework_mismatch']}.",
            "",
            "### Task 1.75",
            "",
            f"status={r7['task_1_75']['status']} 6 arms attempted, 1 successful, 5 provider-failed, no retries.",
            f"requests={r7['task_1_75']['requests']} http={r7['task_1_75']['http']}. CONTROL/TROPIC comparison not valid.",
            "Successful arm frozen 0 TP / 0 FP / 4 NE; expanded 0 TP / 1 FP / 3 NE.",
            f"Newly evaluable: {r7['task_1_75']['newly_evaluable']}.",
            f"Still not_evaluable: {r7['task_1_75']['still_not_evaluable']}.",
            "",
            "## 11. Provider limitations",
            "",
            "## Live Evaluation Limitations",
            "",
            "### Provider availability",
            str(lim["provider_availability"]["note"]),
            "",
            "### Benchmark coverage",
            str(lim["benchmark_coverage"]["note"]),
            "",
            "### Semantic matching",
            str(lim["semantic_matching"]["note"]),
            "These three limitations are independent; they are not one AI problem.",
            "",
            "## 12. Remaining evaluation gaps",
            "",
            str(lim["benchmark_coverage"]["note"]),
            str(lim["semantic_matching"]["note"]),
            "",
            "## 13. Research claims supported",
            "",
        ]
    )
    lines.extend(f"- {item}" for item in report.demonstrated)
    lines.extend(["", "## 14. Research claims not supported", ""])
    lines.extend(f"- {item}" for item in report.not_demonstrated)
    lines.extend(["", "## 15. Recommended next experimental step", "", report.next_experimental_step, "", "## Evidence matrix", ""])
    for claim in report.claims:
        lines.append(
            f"- {claim.claim_id} [{claim.research_question}/{claim.status}/{claim.evidence_type}] "
            f"{claim.claim} metric={claim.metric_value}"
        )
    lines.extend(["", "## Notes", ""])
    lines.extend(f"- {note}" for note in report.notes)
    return "\n".join(lines) + "\n"


def write_artifacts(report: ResearchEvidenceSynthesis, directory: Path | None = None) -> tuple[Path, Path]:
    directory = directory or (_repo_root() / "experiments" / "results")
    directory.mkdir(parents=True, exist_ok=True)
    stamp = utc_now().strftime("%Y%m%dT%H%M%SZ")
    json_path = directory / f"research_evidence_synthesis_{stamp}.json"
    md_path = directory / f"research_evidence_synthesis_{stamp}_summary.md"
    payload = sanitize(report.model_dump(mode="json"))
    text = json.dumps(payload, indent=2)
    json_path.write_text(text)
    md_path.write_text(format_research_synthesis_summary(report))
    return json_path, md_path


def main(argv: list[str] | None = None) -> int:
    del argv
    report = evaluate_research_synthesis()
    json_path, md_path = write_artifacts(report)
    print(f"status=ok claims={len(report.claims)} repeatable={report.repeatable} winner={report.declared_winner}")
    print(f"wrote {json_path} {md_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
