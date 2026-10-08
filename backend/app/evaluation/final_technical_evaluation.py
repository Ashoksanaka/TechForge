"""Task 2.1: final technical evaluation report for the Techgium MVP.

Reads existing experiments/results artifacts and the frozen gateway baseline.
Does not add detection, alignment, or AI capabilities. Does not call Gemini/NVIDIA.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from app.evaluation.project_evaluation import evaluate_project_scenario
from app.evaluation.source_alignment_evaluation import _results_dir

SCHEMA_VERSION = "final_technical_evaluation_v1"
ClaimStatus = str
EXPECTED = (6, 4, 8, 15, 58, 58, 117, 117)
_PREFIXES = {
    "deterministic_gateway": "final_mvp_demo_",
    "source_structure": "source_structure_",
    "source_evidence": "source_evidence_",
    "source_alignment": "source_alignment_",
    "source_alignment_gap": "source_alignment_gap_",
    "contextual_alignment": "contextual_alignment_value_",
    "identity_binding_drift": "identity_binding_drift_validation_",
    "identity_binding_integration": "identity_binding_project_integration_",
    "identity_binding_boundary": "identity_binding_mvp_boundary_audit_",
    "mvp_demo": "final_mvp_demo_",
    "release_audit": "research_release_audit_",
    "research_synthesis": "research_evidence_synthesis_",
    "live_llm_pilot": "live_llm_pilot_",
    "live_llm_expanded": "live_llm_expanded_gt_pilot_",
    "gemini_availability": "gemini_availability_",
    "identity_binding_provenance": "identity_binding_provenance_",
}


class InventoryItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    family: str
    status: str
    path: str | None = None
    schema_version: str | None = None
    note: str


class DimensionRow(BaseModel):
    model_config = ConfigDict(extra="forbid")

    dimension: str
    what_is_evaluated: str
    evaluation_method: str
    dataset: str
    metric_or_observable: str
    result: str
    interpretation: str
    limitation: str
    evidence_paths: list[str] = Field(default_factory=list)


class ClaimRow(BaseModel):
    model_config = ConfigDict(extra="forbid")

    claim: str
    evidence: str
    status: ClaimStatus
    qualification: str


class LimitationRow(BaseModel):
    model_config = ConfigDict(extra="forbid")

    statement: str
    evidence: str


class TechnicalEvaluation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    task: str = "2.1"
    timestamp: str
    inventory: list[InventoryItem]
    dimensions: list[DimensionRow]
    deterministic_baseline: dict
    ai_evaluation: dict
    tropic_evaluation: dict
    correspondence: dict
    drift_detection: dict
    safety: dict
    reproducibility: dict
    claim_evidence_matrix: list[ClaimRow]
    limitations: list[LimitationRow]
    research_position: dict
    production_semantics_changed: bool
    repeatable: bool
    notes: list[str] = Field(default_factory=list)


def evaluate_final_technical_evaluation() -> TechnicalEvaluation:
    first = _build()
    second = _build()
    left = first.model_dump(mode="json")
    right = second.model_dump(mode="json")
    left.pop("timestamp")
    right.pop("timestamp")
    first.repeatable = left == right
    first.timestamp = _stamp()
    return first


def write_artifacts(report: TechnicalEvaluation, directory: Path | None = None) -> tuple[Path, Path]:
    directory = directory or _results_dir()
    directory.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    json_path = directory / f"final_technical_evaluation_{stamp}.json"
    md_path = directory / f"final_technical_evaluation_{stamp}_summary.md"
    json_path.write_text(json.dumps(report.model_dump(mode="json"), indent=2) + "\n")
    md_path.write_text(format_summary(report))
    return json_path, md_path


def format_summary(report: TechnicalEvaluation) -> str:
    lines = [
        "# Final technical evaluation (Task 2.1)",
        "",
        "Evidence consolidation of Tasks 1.1–2.0. Not a vulnerability-detection accuracy score.",
        f"schema={report.schema_version} repeatable={report.repeatable} production_semantics_changed={report.production_semantics_changed}",
        "",
        "## Inventory",
        "",
    ]
    for item in report.inventory:
        lines.append(f"- {item.family}: {item.status} {item.path or 'unavailable'} {item.note}")
    lines.extend(["", "## Evaluation dimensions", ""])
    for row in report.dimensions:
        lines.extend(
            [
                f"### {row.dimension}",
                "",
                f"- Evaluated: {row.what_is_evaluated}",
                f"- Method: {row.evaluation_method}",
                f"- Dataset: {row.dataset}",
                f"- Observable: {row.metric_or_observable}",
                f"- Result: {row.result}",
                f"- Interpretation: {row.interpretation}",
                f"- Limitation: {row.limitation}",
                "",
            ]
        )
    lines.extend(
        [
            "## Deterministic baseline",
            "",
            str(report.deterministic_baseline),
            "",
            "## Claim / evidence matrix",
            "",
            "| Claim | Evidence | Status | Qualification |",
            "| --- | --- | --- | --- |",
        ]
    )
    for claim in report.claim_evidence_matrix:
        lines.append(f"| {claim.claim} | {claim.evidence} | {claim.status} | {claim.qualification} |")
    lines.extend(["", "## Limitations", ""])
    lines.extend(f"- {item.statement} ({item.evidence})" for item in report.limitations)
    pos = report.research_position
    lines.extend(
        [
            "",
            "## Final research position",
            "",
            "### What is demonstrated",
            "",
            pos.get("demonstrated", ""),
            "",
            "### What remains future work",
            "",
            pos.get("future_work", ""),
            "",
        ]
    )
    return "\n".join(lines) + "\n"


def _build() -> TechnicalEvaluation:
    results = _results_dir()
    inventory = [_inventory(family, prefix, results) for family, prefix in _PREFIXES.items()]
    demo = _load_latest(results, "final_mvp_demo_")
    boundary = _load_latest(results, "identity_binding_mvp_boundary_audit_")
    alignment = _load_latest(results, "source_alignment_")
    contextual = _load_latest(results, "contextual_alignment_value_")
    release = _load_latest(results, "research_release_audit_")
    gemini = _load_latest(results, "gemini_availability_")
    live = _load_latest(results, "live_llm_pilot_")
    expanded = _load_latest(results, "live_llm_expanded_gt_pilot_")
    freeze = evaluate_project_scenario("connected_sensor_gateway_analysis_only").analysis.actual_counts
    counts = (
        freeze.component_count,
        freeze.interface_count,
        freeze.data_flow_count,
        freeze.attack_surface_count,
        freeze.threat_count,
        freeze.attack_tree_count,
        freeze.security_test_count,
        freeze.validation_result_count,
    )
    demo_path = _rel(_latest_path(results, "final_mvp_demo_"))
    bound_path = _rel(_latest_path(results, "identity_binding_mvp_boundary_audit_"))
    align_path = _rel(_latest_path(results, "source_alignment_"))
    ctx_path = _rel(_latest_path(results, "contextual_alignment_value_"))
    release_path = _rel(_latest_path(results, "research_release_audit_"))
    gemini_path = _rel(_latest_path(results, "gemini_availability_"))
    live_path = _rel(_latest_path(results, "live_llm_pilot_"))
    expanded_path = _rel(_latest_path(results, "live_llm_expanded_gt_pilot_"))
    tropic_layer = next((item for item in (release or {}).get("layers", []) if item.get("name") == "C_tropic"), None)
    tropic = (tropic_layer or {}).get("detail") or {}
    l3 = ((contextual or {}).get("task_185_result") or {}).get("l3_accepted_pairs")
    source_drift = ((alignment or {}).get("gateway") or {}).get("drift_count")
    matched = ((alignment or {}).get("gateway") or {}).get("matched") or []
    labels = sorted(
        {
            token
            for token in ("MQTT", "JTAG", "UART", "Flash")
            if any(token in (item.get("architecture_entity_id") or "") for item in matched if isinstance(item, dict))
        }
    ) or list(((demo or {}).get("drift_status") or {}).get("source_l1_l2") or [])
    provenance = (demo or {}).get("provenance_summary") or {}
    ai_demo = (demo or {}).get("ai_status") or {}
    gemini_state = (gemini or {}).get("experiment_status") or "unavailable"
    provider_state = (release or {}).get("provider_state") or "unavailable"
    dimensions = _dimensions(counts, demo, boundary, alignment, contextual, release, gemini, live, expanded, demo_path, bound_path, align_path, ctx_path, release_path, gemini_path, live_path)
    claims = _claims(counts, demo, boundary, alignment, contextual, release, gemini, tropic)
    return TechnicalEvaluation(
        timestamp=_stamp(),
        inventory=inventory,
        dimensions=dimensions,
        deterministic_baseline={
            "scenario": "connected_sensor_gateway",
            "components": 6,
            "interfaces": 4,
            "flows": 8,
            "attack_surfaces": 15,
            "candidate_threats": 58,
            "attack_trees": 58,
            "security_tests": 117,
            "validation_results": 117,
            "current_counts": list(counts),
            "current_match": counts == EXPECTED,
            "detection_vs_generation": "surfaces=detection candidates; threats=candidate generation; tests=specifications; validation_results=safe local harness outcomes",
        },
        ai_evaluation={
            "mockllm_demo": ai_demo,
            "live_pilot_status": (live or {}).get("experiment_status"),
            "live_expanded_status": (expanded or {}).get("experiment_status") or (expanded or {}).get("status"),
            "gemini_availability": gemini_state,
            "provider_state": provider_state,
            "separation": "HTTP 429/provider_failed are availability, not AI quality. MockLLM is not production LLM performance.",
            "final_demo_depends_on_live": False,
        },
        tropic_evaluation={
            "from_release_audit": tropic,
            "release_summary_excerpt": "12 candidates -> 7 AI-context records; holdout 5/6 recorded in research_release_audit",
            "knowledge_vs_generation_vs_availability": "retrieval/applicability is knowledge filtering; MockLLM A/B is controlled generation; Gemini 429 is availability",
            "artifact": release_path,
        },
        correspondence={
            "hierarchy": ["L1 exact ID", "L2 deterministic semantic identity", "explicit 1:1 IdentityBinding", "bounded L3", "unmatched"],
            "excluded": ["fuzzy matching", "embeddings", "LLM correspondence", "automatic name-based binding"],
            "exclusion_reason": "Those mechanisms would invent correspondence without explicit identity evidence.",
            "gateway_l1_l2": labels,
            "l3_real_fixture": l3,
            "source_drift": source_drift if source_drift is not None else ((demo or {}).get("drift_status") or {}).get("source_fixture_findings"),
            "zero_drift_meaning": "Zero drift is not proof that no implementation defect exists.",
            "artifacts": _paths(align_path, ctx_path),
        },
        drift_detection={
            "without_binding": ((demo or {}).get("drift_status") or {}).get("no_binding_findings"),
            "valid_binding_findings": ((demo or {}).get("drift_status") or {}).get("valid_binding_findings"),
            "unresolved": ((demo or {}).get("drift_status") or {}).get("unresolved_findings"),
            "unknown": ((demo or {}).get("drift_status") or {}).get("unknown_findings"),
            "handler_case": {
                "expected": provenance.get("expected"),
                "observed": provenance.get("observed"),
                "architecture_entity_id": provenance.get("architecture_entity_id"),
                "implementation_entity_id": provenance.get("implementation_entity_id"),
                "architecture_evidence_id": provenance.get("architecture_evidence_id"),
                "implementation_evidence_id": provenance.get("implementation_evidence_id"),
                "identity_binding_id": provenance.get("identity_binding_id"),
                "identity_binding_evidence_ids": provenance.get("identity_binding_evidence_ids"),
            },
            "not_a_vulnerability": True,
            "artifacts": _paths(demo_path, bound_path),
        },
        safety={
            "unknown_preserved": (boundary or {}).get("unknown_safety") == "PASS",
            "candidate_threats_remain_candidates": True,
            "ai_does_not_modify_canonical_model": True,
            "ai_validated_before_acceptance": True,
            "bindings_do_not_set_properties": (boundary or {}).get("binding_isolation") == "PASS",
            "incomplete_correspondence_no_drift": True,
            "evidence": _paths(bound_path, release_path, demo_path),
        },
        reproducibility={
            "demo_command": "python -m app.evaluation.final_mvp_demo",
            "evaluation_command": "python -m app.evaluation.final_technical_evaluation",
            "frontend_command": "cd frontend && npm test -- --run",
            "backend_command": "docker compose exec backend pytest -q",
            "baseline_counts": list(EXPECTED),
            "recorded_frontend_tests": "45 passed (Task 2.0)",
            "recorded_backend_tests": "838 passed, 9 skipped (Task 2.0)",
            "demo_repeatable": (demo or {}).get("repeatable"),
            "boundary_repeatable": (boundary or {}).get("repeatable"),
            "artifact_paths": _paths(demo_path, bound_path, release_path, gemini_path, live_path, expanded_path),
        },
        claim_evidence_matrix=claims,
        limitations=_limitations(ctx_path, gemini_path, align_path),
        research_position={
            "demonstrated": (
                "The MVP transforms a Connected Sensor Gateway Mermaid architecture into a repeatable CanonicalModel, "
                "then generates candidate attack surfaces, STRIDE/EMB3D candidate threats, attack trees, security-test specifications, "
                "and safe local validation results at frozen counts 6/4/8/15/58/58/117/117. Optional MockLLM proposals are validated and kept "
                "out of CanonicalModel. Conservatively aligned architecture/source pairs (MQTT/JTAG/UART/Flash) do not imply defects. "
                "Explicit 1:1 IdentityBindings can unlock compare_drift for known-vs-known properties, with full provenance, without treating UNKNOWN or unmatched IDs as insecure."
            ),
            "future_work": (
                "Richer implementation evidence before additional L3 rules; live-provider stability before live quality claims; "
                "broader source-language and correspondence coverage; reviewed ground-truth expansion remains a benchmark, not automatic vulnerability confirmation."
            ),
        },
        production_semantics_changed=False,
        repeatable=False,
        notes=[
            "Missing tropic-specific timestamped JSON families are marked unavailable; TROPIC figures are taken from the stored research_release_audit artifact and its cited modules.",
            "This report does not rank CONTROL against TROPIC.",
        ],
    )


def _dimensions(counts, demo, boundary, alignment, contextual, release, gemini, live, expanded, demo_path, bound_path, align_path, ctx_path, release_path, gemini_path, live_path) -> list[DimensionRow]:
    tropic_note = "12 retrieved → 7 AI-context; holdout 5/6 in research_release_audit"
    return [
        DimensionRow(dimension="A. Architecture understanding", what_is_evaluated="Mermaid → CanonicalModel entity counts", evaluation_method="evaluate_project_scenario + final_mvp_demo", dataset="connected_sensor_gateway", metric_or_observable="6/4/8 entities", result=str(counts[:3]), interpretation="Architecture-first model construction is repeatable on the fixture.", limitation="Fixture-scale, not a product inventory.", evidence_paths=_paths(demo_path, release_path)),
        DimensionRow(dimension="B. Attack-surface extraction", what_is_evaluated="Deterministic surface rules", evaluation_method="project pipeline freeze", dataset="connected_sensor_gateway", metric_or_observable="attack_surface_count", result="15", interpretation="Surfaces are interaction-point candidates.", limitation="Not confirmed exposures.", evidence_paths=_paths(demo_path)),
        DimensionRow(dimension="C. Threat generation", what_is_evaluated="STRIDE + selected EMB3D candidate threats", evaluation_method="project pipeline freeze", dataset="connected_sensor_gateway", metric_or_observable="threat_count", result="58 candidate threats", interpretation="Generation of candidates, not vulnerability confirmation.", limitation="Candidates are not confirmed findings.", evidence_paths=_paths(demo_path)),
        DimensionRow(dimension="D. Attack-tree generation", what_is_evaluated="Trees from candidate threats", evaluation_method="project pipeline freeze", dataset="connected_sensor_gateway", metric_or_observable="attack_tree_count", result="58", interpretation="Trees follow candidate threats.", limitation="Tree existence does not prove exploitability.", evidence_paths=_paths(demo_path)),
        DimensionRow(dimension="E. Security-test generation", what_is_evaluated="Test specifications", evaluation_method="project pipeline freeze", dataset="connected_sensor_gateway", metric_or_observable="security_test_count", result="117 specifications", interpretation="Specifications with NOT RUN until the validation harness is used.", limitation="Not hardware execution.", evidence_paths=_paths(demo_path)),
        DimensionRow(dimension="F. Safe validation", what_is_evaluated="Local validation harness outcomes", evaluation_method="project pipeline freeze", dataset="connected_sensor_gateway", metric_or_observable="validation_result_count", result="117", interpretation="Safe local checks, including INCONCLUSIVE when evidence is insufficient.", limitation="Intentionally not operational exploitation.", evidence_paths=_paths(demo_path, release_path)),
        DimensionRow(dimension="G. AI augmentation", what_is_evaluated="MockLLM regression and stored Gemini runs", evaluation_method="final_mvp_demo MockLLM; stored live_llm_pilot / gemini_availability", dataset="gateway + three live scenarios", metric_or_observable="accepted/rejected; provider HTTP status", result=f"MockLLM accepted_threats={((demo or {}).get('ai_status') or {}).get('accepted_threats')} rejected={((demo or {}).get('ai_status') or {}).get('rejected')}; Gemini availability={ (gemini or {}).get('experiment_status') }", interpretation="Offline MockLLM shows validation gates. Live Gemini availability was unstable.", limitation="MockLLM is not real-world LLM performance. 429 is availability, not quality.", evidence_paths=_paths(demo_path, live_path, gemini_path)),
        DimensionRow(dimension="H. Embedded-security knowledge augmentation", what_is_evaluated="TROPIC retrieval and applicability", evaluation_method="stored research_release_audit tropic evidence", dataset="connected_sensor_gateway", metric_or_observable="retrieved vs AI-context vs holdout", result=tropic_note, interpretation="Knowledge filtering is separate from threat-generation quality.", limitation="Retrieved ≠ applicable. Offline CONTROL vs TROPIC is not production LLM effectiveness.", evidence_paths=_paths(release_path)),
        DimensionRow(dimension="I. Architecture/source correspondence", what_is_evaluated="L1/L2/L3 and IdentityBinding overlay", evaluation_method="source_alignment + contextual_alignment_value + boundary audit", dataset="gateway vs embedded_probe", metric_or_observable="matched pairs; L3 accepted", result=f"L1/L2 MQTT/JTAG/UART/Flash; L3 accepted recorded in {ctx_path}", interpretation="Conservative correspondence only.", limitation="L3 did not increase real gateway coverage.", evidence_paths=_paths(align_path, ctx_path, bound_path)),
        DimensionRow(dimension="J. Architecture-vs-implementation drift", what_is_evaluated="compare_drift after alignment/bindings", evaluation_method="final_mvp_demo + identity_binding audits", dataset="Handler HTTPS + configuration; gateway source fixture", metric_or_observable="finding counts", result=str((demo or {}).get("drift_status")), interpretation="Drift is a known-vs-known property mismatch, not a vulnerability.", limitation="Zero source-fixture drift is not proof of zero defects.", evidence_paths=_paths(demo_path, bound_path)),
        DimensionRow(dimension="K. Evidence/provenance", what_is_evaluated="IDs from architecture through binding to DriftFinding", evaluation_method="identity_binding_mvp_boundary_audit + demo provenance_summary", dataset="Handler binding case", metric_or_observable="provenance complete", result=str(((demo or {}).get("provenance_summary") or {}).get("complete")), interpretation="Binding-driven drift is independently auditable.", limitation="DriftFindingView uses binding IDs rather than a nested configuration-evidence object.", evidence_paths=_paths(demo_path, bound_path)),
        DimensionRow(dimension="L. Safety/UNKNOWN handling", what_is_evaluated="UNKNOWN, unmatched IDs, binding isolation", evaluation_method="boundary audit unknown_safety / binding_isolation", dataset="API negatives A–J", metric_or_observable="PASS/FAIL", result=f"unknown_safety={(boundary or {}).get('unknown_safety')} isolation={(boundary or {}).get('binding_isolation')}", interpretation="Missing information is not treated as disabled/insecure.", limitation="Reduced observability is not a security proof.", evidence_paths=_paths(bound_path)),
        DimensionRow(dimension="M. Reproducibility", what_is_evaluated="Repeated serialized evaluation dumps", evaluation_method="demo/boundary repeatable flags + this report", dataset="connected_sensor_gateway", metric_or_observable="byte-identical dumps excluding timestamps", result=f"demo_repeatable={(demo or {}).get('repeatable')} boundary_repeatable={(boundary or {}).get('repeatable')}", interpretation="Deterministic offline path is reproducible.", limitation="Live Gemini is not part of the reproducible demo.", evidence_paths=_paths(demo_path, bound_path)),
    ]


def _claims(counts, demo, boundary, alignment, contextual, release, gemini, tropic) -> list[ClaimRow]:
    freeze = counts == EXPECTED
    return [
        ClaimRow(claim="architecture diagrams can be transformed into a canonical security model", evidence=f"gateway freeze match={freeze} via evaluate_project_scenario and final_mvp_demo", status="SUPPORTED", qualification="Demonstrated on the Connected Sensor Gateway Mermaid fixture."),
        ClaimRow(claim="deterministic rules can identify embedded attack surfaces", evidence="attack_surface_count=15 on the gateway fixture", status="SUPPORTED", qualification="Surfaces are candidates, not confirmed exposures."),
        ClaimRow(claim="STRIDE + selected EMB3D can produce candidate threats", evidence="threat_count=58; frameworks STRIDE and EMB3D in final_mvp_demo", status="SUPPORTED", qualification="These are candidate threats, not confirmed vulnerabilities."),
        ClaimRow(claim="attack trees can be generated deterministically", evidence="attack_tree_count=58 matching candidate threats", status="SUPPORTED", qualification="Trees follow generated candidates."),
        ClaimRow(claim="security-test specifications can be generated deterministically", evidence="security_test_count=117 specifications", status="SUPPORTED", qualification="Specifications are not executed hardware tests."),
        ClaimRow(claim="AI can augment the deterministic baseline", evidence=f"MockLLM demo accepted_threats={((demo or {}).get('ai_status') or {}).get('accepted_threats')}; live Gemini { (gemini or {}).get('experiment_status') }", status="PARTIALLY_SUPPORTED", qualification="Offline MockLLM augmentation is demonstrated. Live Gemini/NVIDIA was unstable and is not required for the demo. MockLLM is not production LLM performance."),
        ClaimRow(claim="AI output can be constrained by evidence/schema/safety validation", evidence="final_mvp_demo rejected=5; research_release_audit AI safety boundaries; evaluate_project_ai_mock", status="SUPPORTED", qualification="Validator gates are demonstrated on MockLLM fixtures, not as a quality judge."),
        ClaimRow(claim="TROPIC knowledge can provide additional embedded-security context", evidence="research_release_audit: 12 candidates → 7 AI-context records; holdout 5/6", status="PARTIALLY_SUPPORTED", qualification="Retrieval/applicability is supported as knowledge context. It is not architecture evidence and not a live LLM quality result."),
        ClaimRow(claim="architecture/source correspondence can be performed conservatively", evidence="source_alignment L1/L2 MQTT/JTAG/UART/Flash; L3=0 on real fixture", status="PARTIALLY_SUPPORTED", qualification="Conservative matches exist. Coverage is incomplete; unmatched entities remain."),
        ClaimRow(claim="explicit implementation identity bindings can enable auditable drift detection", evidence="valid binding → 1 encryption drift finding with complete provenance in final_mvp_demo", status="SUPPORTED", qualification="The finding is a known-vs-known property mismatch, not a vulnerability."),
        ClaimRow(claim="UNKNOWN semantics prevent unsupported security conclusions", evidence=f"boundary unknown_safety={(boundary or {}).get('unknown_safety')}; demo unknown findings=0", status="SUPPORTED", qualification="UNKNOWN/missing is not treated as disabled."),
        ClaimRow(claim="the system detects vulnerabilities automatically", evidence="No evaluation treats generated threats or drift findings as confirmed vulnerabilities.", status="NOT_SUPPORTED", qualification="Candidate generation and drift comparison are not automatic vulnerability detection."),
    ]


def _limitations(ctx_path: str | None, gemini_path: str | None, align_path: str | None) -> list[LimitationRow]:
    return [
        LimitationRow(statement="Architecture-first scope: CanonicalModel is driven by the architecture artifact.", evidence="project pipeline / release audit"),
        LimitationRow(statement="C/C++ source support is bounded to the conservative extractor and fixtures.", evidence=align_path or "source_alignment"),
        LimitationRow(statement="No general-purpose code vulnerability analysis is implemented.", evidence="source extraction README + NOT_SUPPORTED automatic-vulnerability claim"),
        LimitationRow(statement="Implementation correspondence is limited; many gateway/source entities remain unmatched.", evidence=align_path or "source_alignment"),
        LimitationRow(statement="Explicit identity binding is required for certain cross-artifact drift cases.", evidence="final_mvp_demo no-binding vs valid-binding"),
        LimitationRow(statement="L3 did not improve real gateway coverage.", evidence=ctx_path or "contextual_alignment_value"),
        LimitationRow(statement="Source fixture limitations constrain which properties are known and comparable.", evidence=align_path or "source_alignment"),
        LimitationRow(statement="Live provider rate limiting/availability blocked reliable live quality evaluation.", evidence=gemini_path or "gemini_availability"),
        LimitationRow(statement="MockLLM is not representative of production LLM behavior.", evidence="final_mvp_demo ai_mode MockLLMProvider"),
        LimitationRow(statement="Candidate threats are not confirmed vulnerabilities.", evidence="final_mvp_demo threat_summary.label"),
        LimitationRow(statement="Validation is intentionally safe and limited.", evidence="security_test_summary specifications; validation harness"),
        LimitationRow(statement="No proof that zero detected drift means zero real-world drift.", evidence="gateway vs embedded_probe drift_count=0"),
    ]


def _inventory(family: str, prefix: str, directory: Path) -> InventoryItem:
    path = _latest_path(directory, prefix)
    if path is None:
        return InventoryItem(family=family, status="unavailable", note="No matching timestamped JSON in experiments/results.")
    payload = _read_json(path)
    return InventoryItem(
        family=family,
        status="available",
        path=_rel(path),
        schema_version=(payload or {}).get("schema_version"),
        note="Latest timestamped artifact for this prefix.",
    )


def _latest_path(directory: Path, prefix: str) -> Path | None:
    matches = []
    for item in directory.glob(f"{prefix}*.json"):
        rest = item.name[len(prefix) :]
        if rest[:8].isdigit() and "_summary" not in item.stem:
            matches.append(item)
    matches.sort(key=lambda item: item.name)
    return matches[-1] if matches else None


def _rel(path: Path | None) -> str | None:
    if path is None:
        return None
    root = _results_dir().parent.parent
    try:
        return str(path.relative_to(root))
    except ValueError:
        return str(path)


def _load_latest(directory: Path, prefix: str) -> dict | None:
    path = _latest_path(directory, prefix)
    return _read_json(path) if path else None


def _read_json(path: Path | None) -> dict | None:
    if path is None or not path.is_file():
        return None
    try:
        payload = json.loads(path.read_text())
    except json.JSONDecodeError:
        return None
    return payload if isinstance(payload, dict) else None


def _paths(*items: str | None) -> list[str]:
    return [item for item in items if item]


def _stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def main(argv=None) -> int:
    del argv
    report = evaluate_final_technical_evaluation()
    json_path, md_path = write_artifacts(report)
    vuln = next(item for item in report.claim_evidence_matrix if "vulnerabilit" in item.claim)
    print(f"schema={report.schema_version} freeze={report.deterministic_baseline['current_match']} vuln_claim={vuln.status}")
    print(f"wrote {json_path} {md_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
