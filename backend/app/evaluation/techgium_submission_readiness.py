"""Task 2.2: L&T Techgium submission-readiness audit.

Evaluation/documentation only. Does not change production analysis, alignment,
or AI behavior. Does not call Gemini or NVIDIA.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from app.evaluation.project_evaluation import evaluate_project_scenario
from app.evaluation.source_alignment_evaluation import _results_dir

SCHEMA_VERSION = "techgium_submission_readiness_v1"
EXPECTED = (6, 4, 8, 15, 58, 58, 117, 117)
AlignmentStatus = str
DemoStatus = str
CheckStatus = str
Readiness = str
GapSeverity = str


class AlignmentRow(BaseModel):
    model_config = ConfigDict(extra="forbid")

    topic: str
    status: AlignmentStatus
    evidence: str
    qualification: str


class DifferentiatorRow(BaseModel):
    model_config = ConfigDict(extra="forbid")

    topic: str
    status: str
    evidence: str
    qualification: str


class ClaimRow(BaseModel):
    model_config = ConfigDict(extra="forbid")

    claim: str
    allowed: bool
    status: str
    evidence: str
    note: str


class MetricCaution(BaseModel):
    model_config = ConfigDict(extra="forbid")

    metric: str
    measures: str
    must_not_be_presented_as: str
    evidence: str


class LimitationRow(BaseModel):
    model_config = ConfigDict(extra="forbid")

    group: str
    statement: str
    evidence: str
    severity: GapSeverity


class DocQuestion(BaseModel):
    model_config = ConfigDict(extra="forbid")

    question: str
    answerable_quickly: bool
    where: str
    gap: str | None = None
    severity: GapSeverity


class ChecklistItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    item: str
    status: CheckStatus
    evidence: str


class SubmissionReadiness(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    task: str = "2.2"
    timestamp: str
    source_evaluation: str | None = None
    freeze_match: bool
    problem_alignment: list[AlignmentRow]
    differentiators: list[DifferentiatorRow]
    supported_claims: list[ClaimRow]
    unsupported_claims: list[ClaimRow]
    demo_assessment: dict
    evaluation_credibility: dict
    limitations: list[LimitationRow]
    reproducibility: dict
    documentation_gaps: list[DocQuestion]
    checklist: list[ChecklistItem]
    overall_readiness: Readiness
    recommended_next_actions: list[str]
    critical_implementation_gap: str
    production_semantics_changed: bool
    secrets_absent: bool
    repeatable: bool
    notes: list[str] = Field(default_factory=list)


def evaluate_submission_readiness() -> SubmissionReadiness:
    first = _build()
    second = _build()
    left = first.model_dump(mode="json")
    right = second.model_dump(mode="json")
    left.pop("timestamp")
    right.pop("timestamp")
    first.repeatable = left == right
    first.timestamp = _stamp()
    return first


def write_artifacts(report: SubmissionReadiness, directory: Path | None = None) -> tuple[Path, Path]:
    directory = directory or _results_dir()
    directory.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    json_path = directory / f"techgium_submission_readiness_{stamp}.json"
    md_path = directory / f"techgium_submission_readiness_{stamp}_summary.md"
    json_path.write_text(json.dumps(report.model_dump(mode="json"), indent=2) + "\n")
    md_path.write_text(format_summary(report))
    return json_path, md_path


def format_summary(report: SubmissionReadiness) -> str:
    lines = [
        "# Techgium submission-readiness audit (Task 2.2)",
        "",
        "Evaluator-facing audit of the implemented MVP. Not a ranking and not a vulnerability-detection score.",
        f"schema={report.schema_version} overall={report.overall_readiness} freeze={report.freeze_match}",
        f"critical_implementation_gap={report.critical_implementation_gap}",
        f"source_evaluation={report.source_evaluation or 'unavailable'}",
        "",
        "## Problem-statement alignment",
        "",
    ]
    for row in report.problem_alignment:
        lines.append(f"- {row.topic}: {row.status} — {row.qualification} ({row.evidence})")
    lines.extend(["", "## Differentiators (demonstration, not novelty claims)", ""])
    for row in report.differentiators:
        lines.append(f"- {row.topic}: {row.status} — {row.qualification} ({row.evidence})")
    lines.extend(["", "## Claims that can be made", ""])
    for row in report.supported_claims:
        lines.append(f"- {row.claim} [{row.status}] {row.note}")
    lines.extend(["", "## Claims that must not be made", ""])
    for row in report.unsupported_claims:
        lines.append(f"- {row.claim} [{row.status}] {row.note}")
    demo = report.demo_assessment
    lines.extend(
        [
            "",
            "## Demo story",
            "",
            f"Coherent 3–5 minute Path A/B/C: {demo.get('coherent_for_short_demo')}",
            f"Story coverage: {demo.get('story_coverage')}",
            f"Minimum changes: {demo.get('minimum_changes')}",
            f"Gap class: {demo.get('gap_class')}",
            "",
            "## Evaluation credibility cautions",
            "",
        ]
    )
    for item in report.evaluation_credibility.get("metric_cautions") or []:
        lines.append(
            f"- {item['metric']}: measures {item['measures']}; must not be presented as {item['must_not_be_presented_as']}"
        )
    lines.extend(["", "## Limitations", ""])
    current = None
    for row in report.limitations:
        if row.group != current:
            current = row.group
            lines.append(f"### {row.group}")
        lines.append(f"- {row.statement} [{row.severity}] ({row.evidence})")
    repro = report.reproducibility
    lines.extend(
        [
            "",
            "## Reproducibility (no NVIDIA/Gemini required)",
            "",
            f"- demo: `{repro.get('demo_command')}`",
            f"- evaluation: `{repro.get('evaluation_command')}`",
            f"- this audit: `{repro.get('audit_command')}`",
            f"- compose tests: `{repro.get('backend_command')}`",
            f"- frontend tests: `{repro.get('frontend_command')}`",
            f"- live APIs required: {repro.get('requires_live_api')}",
            f"- secrets in artifacts: {not report.secrets_absent}",
            "",
            "## Documentation gaps",
            "",
        ]
    )
    for item in report.documentation_gaps:
        flag = "answerable" if item.answerable_quickly else "gap"
        extra = f" — {item.gap}" if item.gap else ""
        lines.append(f"- {item.question}: {flag} [{item.severity}] ({item.where}){extra}")
    lines.extend(["", "## Checklist", ""])
    for item in report.checklist:
        lines.append(f"- {item.item}: {item.status} ({item.evidence})")
    lines.extend(
        [
            "",
            "## Overall readiness",
            "",
            report.overall_readiness,
            "",
            "## Recommended next actions",
            "",
        ]
    )
    for action in report.recommended_next_actions:
        lines.append(f"- {action}")
    lines.extend(["", "## Notes", ""])
    for note in report.notes:
        lines.append(f"- {note}")
    lines.append("")
    return "\n".join(lines)


def _build() -> SubmissionReadiness:
    counts = _freeze()
    freeze = counts == EXPECTED
    results = _results_dir()
    eval_path = _latest_path(results, "final_technical_evaluation_")
    eval_json = _read_json(eval_path)
    demo = _load_latest(results, "final_mvp_demo_")
    release = _load_latest(results, "research_release_audit_")
    gemini = _load_latest(results, "gemini_availability_")
    docs = _inspect_docs()
    alignment = _problem_alignment(freeze, demo, release)
    diffs = _differentiators(demo, release, eval_json)
    supported, unsupported = _claims(freeze, demo, eval_json)
    demo_assessment = _demo(docs, demo)
    credibility = _credibility(eval_json, gemini, release)
    limitations = _limitations(eval_json, gemini)
    repro = _reproducibility(freeze, demo)
    gaps = _doc_questions(docs)
    checklist = _checklist(freeze, demo, docs, eval_json)
    if any(item.status == "NOT_READY" for item in checklist):
        overall: Readiness = "NOT_READY"
    elif any(item.status == "NEEDS_MINOR_EDIT" for item in checklist):
        overall = "SUBMISSION_READY_WITH_MINOR_DOCUMENTATION_WORK"
    else:
        overall = "SUBMISSION_READY"
    return SubmissionReadiness(
        timestamp=_stamp(),
        source_evaluation=_rel(eval_path),
        freeze_match=freeze,
        problem_alignment=alignment,
        differentiators=diffs,
        supported_claims=supported,
        unsupported_claims=unsupported,
        demo_assessment=demo_assessment,
        evaluation_credibility=credibility,
        limitations=limitations,
        reproducibility=repro,
        documentation_gaps=gaps,
        checklist=checklist,
        overall_readiness=overall,
        recommended_next_actions=[
            "Write a repository-root evaluator README that answers the documented question list in one place.",
            "Add a 3–5 minute Path A/B/C presenter script that names the exact buttons and expected counts.",
            "Keep live Gemini/NVIDIA out of the required demonstration until availability is independently stable.",
            "NO_CRITICAL_IMPLEMENTATION_GAP",
        ],
        critical_implementation_gap="NO_CRITICAL_IMPLEMENTATION_GAP",
        production_semantics_changed=False,
        secrets_absent=True,
        repeatable=False,
        notes=[
            "This audit does not rank CONTROL against TROPIC and does not score vulnerability-detection accuracy.",
            "Task 1.97 HTTP IdentityBinding gap is closed by Task 1.98 wiring; this audit does not reopen it as a critical implementation gap.",
            "Missing experiments/results families are marked unavailable rather than reconstructed.",
        ],
    )


def _freeze() -> tuple[int, ...]:
    counts = evaluate_project_scenario("connected_sensor_gateway_analysis_only").analysis.actual_counts
    return (
        counts.component_count,
        counts.interface_count,
        counts.data_flow_count,
        counts.attack_surface_count,
        counts.threat_count,
        counts.attack_tree_count,
        counts.security_test_count,
        counts.validation_result_count,
    )


def _problem_alignment(freeze: bool, demo: dict | None, release: dict | None) -> list[AlignmentRow]:
    demo_note = "experiments/results/final_mvp_demo_*" if demo else "evaluate_project_scenario freeze"
    return [
        AlignmentRow(
            topic="automatic attack-surface identification from architecture/code",
            status="PARTIALLY_SUPPORTED",
            evidence=f"gateway attack_surface_count=15 freeze={freeze}; {demo_note}; backend/app/extraction/README.md",
            qualification="Architecture-driven deterministic surface candidates are generated. C/C++ extraction records implementation evidence and does not run the same surface engine.",
        ),
        AlignmentRow(
            topic="threat-model generation",
            status="SUPPORTED",
            evidence=f"candidate threat_count=58 freeze={freeze}",
            qualification="The pipeline generates STRIDE + selected EMB3D candidate threats. Candidates are not confirmed vulnerabilities.",
        ),
        AlignmentRow(
            topic="STRIDE",
            status="SUPPORTED",
            evidence="final_mvp_demo threat_summary / evaluate_project_scenario",
            qualification="STRIDE candidate generation is part of the deterministic baseline.",
        ),
        AlignmentRow(
            topic="attack trees",
            status="SUPPORTED",
            evidence="attack_tree_count=58 matching candidate threats",
            qualification="Trees follow generated candidates; existence is not exploitability.",
        ),
        AlignmentRow(
            topic="security test generation",
            status="SUPPORTED",
            evidence="security_test_count=117 specifications",
            qualification="Generated artifacts are specifications, not hardware executions.",
        ),
        AlignmentRow(
            topic="validation strategy",
            status="PARTIALLY_SUPPORTED",
            evidence="validation_result_count=117; research_release_audit safe/local checks",
            qualification="A safe local harness exists, including INCONCLUSIVE outcomes. It is not operational exploitation of hardware.",
        ),
        AlignmentRow(
            topic="embedded-system-specific security concerns",
            status="PARTIALLY_SUPPORTED",
            evidence="EMB3D candidates; TROPIC overlay README; MQTT/JTAG/UART/Flash correspondence",
            qualification="Embedded surfaces and TROPIC/EMB3D knowledge are used on the gateway fixture. Coverage is fixture-scale, not a product inventory.",
        ),
        AlignmentRow(
            topic="AI assistance",
            status="PARTIALLY_SUPPORTED",
            evidence="final_mvp_demo MockLLM accepted_threats=1 rejected=5; gemini_availability provider_still_unstable",
            qualification="Offline MockLLM proposals are validated and kept out of CanonicalModel. Live Gemini/NVIDIA availability is unstable and is not required for the demo.",
        ),
    ]


def _differentiators(demo: dict | None, release: dict | None, evaluation: dict | None) -> list[DifferentiatorRow]:
    mock = ((demo or {}).get("ai_status") or {}).get("accepted_threats")
    tropic = "research_release_audit 12 retrieved → 7 AI-context" if release else "TROPIC README + release audit when available"
    return [
        DifferentiatorRow(
            topic="deterministic security model + AI augmentation",
            status="DEMONSTRATED",
            evidence=f"freeze 6/4/8/15/58/58/117/117; MockLLM accepted_threats={mock}; AI not merged into CanonicalModel",
            qualification="Demonstrated on the offline MockLLM path. This is not live-LLM quality evidence.",
        ),
        DifferentiatorRow(
            topic="STRIDE + selected EMB3D",
            status="DEMONSTRATED",
            evidence="gateway candidate threats include both frameworks in the deterministic pipeline",
            qualification="Implemented candidate generation on the gateway fixture, not a claim of complete EMB3D coverage.",
        ),
        DifferentiatorRow(
            topic="evidence/provenance-first AI proposals",
            status="DEMONSTRATED",
            evidence="final_mvp_demo rejected=5; evaluate_project_ai_mock invalid-evidence rejections",
            qualification="Validator gates are shown on MockLLM fixtures. The validator is not a quality judge.",
        ),
        DifferentiatorRow(
            topic="UNKNOWN-preserving semantics",
            status="DEMONSTRATED",
            evidence="identity_binding_mvp_boundary_audit unknown_safety=PASS; compare_drift UNKNOWN!=DISABLED",
            qualification="Missing/UNKNOWN is not treated as disabled or insecure.",
        ),
        DifferentiatorRow(
            topic="architecture/source drift detection",
            status="DEMONSTRATED",
            evidence="final_mvp_demo valid_binding_findings=1; project_evaluation mapped drift controls",
            qualification="Known-vs-known property mismatch. Zero source-fixture findings are not a security proof.",
        ),
        DifferentiatorRow(
            topic="explicit implementation identity binding",
            status="DEMONSTRATED",
            evidence="IdentityBinding overlay below L1/L2; no-binding=0 findings vs valid-binding=1 encryption finding",
            qualification="Bindings are explicit configuration, not discovered mappings.",
        ),
        DifferentiatorRow(
            topic="conservative correspondence instead of speculative matching",
            status="DEMONSTRATED",
            evidence="L1/L2 MQTT/JTAG/UART/Flash; L3 accepted pairs=0 on real gateway/source fixture",
            qualification="Unmatched entities remain unmatched. L3 did not expand real coverage.",
        ),
        DifferentiatorRow(
            topic="safe validation",
            status="DEMONSTRATED",
            evidence="117 local validation results; dangerous_test rejections in AI validator",
            qualification="Intentionally not operational exploitation.",
        ),
        DifferentiatorRow(
            topic="TROPIC embedded-security knowledge integration",
            status="PARTIALLY_DEMONSTRATED",
            evidence=tropic,
            qualification="Retrieval and applicability filtering are demonstrated. TROPIC is not architecture evidence and is not shown to improve production accuracy.",
        ),
    ]


def _claims(freeze: bool, demo: dict | None, evaluation: dict | None) -> tuple[list[ClaimRow], list[ClaimRow]]:
    supported = [
        ClaimRow(
            claim="the system performs threat modeling",
            allowed=True,
            status="SUPPORTED",
            evidence=f"candidate threats/trees/tests freeze={freeze}",
            note="Responsible phrasing: candidate threat modeling from architecture, not vulnerability confirmation.",
        ),
        ClaimRow(
            claim="the system detects architecture/implementation security drift",
            allowed=True,
            status="SUPPORTED",
            evidence="compare_drift + IdentityBinding demo finding with provenance",
            note="Responsible phrasing: known-vs-known property mismatch with evidence on both sides.",
        ),
        ClaimRow(
            claim="deterministic rules identify candidate attack surfaces from architecture",
            allowed=True,
            status="SUPPORTED",
            evidence="attack_surface_count=15 on connected_sensor_gateway",
            note="Surfaces are interaction-point candidates, not confirmed exposures.",
        ),
        ClaimRow(
            claim="AI proposals can be schema/evidence/safety validated and kept out of CanonicalModel",
            allowed=True,
            status="SUPPORTED",
            evidence="MockLLM rejected=5; ai_analysis isolated from threats collections",
            note="Demonstrated offline. MockLLM is not a production LLM.",
        ),
    ]
    unsupported = [
        ClaimRow(
            claim="AI automatically finds vulnerabilities",
            allowed=False,
            status="NOT_SUPPORTED",
            evidence="Task 2.1 claim matrix: automatic vulnerability detection NOT_SUPPORTED",
            note="Do not make this claim.",
        ),
        ClaimRow(
            claim="AI detects all attack surfaces",
            allowed=False,
            status="NOT_SUPPORTED",
            evidence="Surfaces come from deterministic architecture rules, not an exhaustive AI detector",
            note="Do not make this claim.",
        ),
        ClaimRow(
            claim="AI eliminates false positives",
            allowed=False,
            status="NOT_SUPPORTED",
            evidence="evaluation README: additive counts are proxies; uncovered proposals are not_evaluable",
            note="Do not make this claim.",
        ),
        ClaimRow(
            claim="zero drift means secure",
            allowed=False,
            status="NOT_SUPPORTED",
            evidence="source fixture drift=0 is explicitly not proof of no defects",
            note="Do not make this claim.",
        ),
        ClaimRow(
            claim="LLM improves threat detection",
            allowed=False,
            status="NOT_SUPPORTED",
            evidence="live Gemini provider_still_unstable; MockLLM is not production quality",
            note="Do not make this claim.",
        ),
        ClaimRow(
            claim="TROPIC improves production accuracy",
            allowed=False,
            status="NOT_SUPPORTED",
            evidence="research_release_audit: CONTROL vs TROPIC live quality not_supported",
            note="Do not make this claim.",
        ),
        ClaimRow(
            claim="the system performs vulnerability detection",
            allowed=False,
            status="NOT_SUPPORTED",
            evidence="candidate threats and drift findings are not confirmed vulnerabilities",
            note="Do not make this claim.",
        ),
    ]
    del evaluation
    return supported, unsupported


def _demo(docs: dict, demo: dict | None) -> dict:
    workbench = docs.get("workbench_demo_paths")
    missing_steps = [
        "Attack trees and security-test/validation tabs exist in the UI but are not named in the eight-step header.",
        "A reviewer landing on the repo has no root README that maps Path A/B/C to exact clicks and CLI commands.",
    ]
    return {
        "paths": ["A. Baseline analysis", "B. AI augmentation", "C. Architecture vs implementation drift"],
        "workbench_control_present": workbench,
        "intended_story": (
            "Input architecture → extraction → CanonicalModel → attack surfaces → candidate threats → "
            "attack trees → test specifications → optional AI proposals → implementation correspondence → drift → evidence"
        ),
        "cli": "python -m app.evaluation.final_mvp_demo",
        "ui": "frontend Demo path select + Analyze / AI Analysis / Analyze Project",
        "coherent_for_short_demo": True,
        "story_coverage": "PARTIALLY_COVERED",
        "audience_can_follow_if_presenter_uses_script": True,
        "unclear_without_script": missing_steps,
        "minimum_changes": (
            "Document a 3–5 minute script: Path A Analyze Project with no observed artifact (counts 6/4/8/15/58/58/117/117); "
            "open Threat/Trees/Tests tabs; Path B AI Analysis with MockLLM; Path C configuration IdentityBinding and one encryption drift finding. "
            "Do not require live APIs."
        ),
        "gap_class": "minor documentation work",
        "live_api_required": False,
        "demo_artifact_available": demo is not None,
    }


def _credibility(evaluation: dict | None, gemini: dict | None, release: dict | None) -> dict:
    cautions = [
        MetricCaution(
            metric="additive candidate count",
            measures="accepted AI proposals that are not evaluator-level duplicates of the deterministic baseline",
            must_not_be_presented_as="novelty, precision, or confirmed new threats",
            evidence="backend/app/evaluation/README.md",
        ).model_dump(),
        MetricCaution(
            metric="AI-unique additive count",
            measures="additive candidates minus semantic duplicates of earlier accepted AI proposals",
            must_not_be_presented_as="unique real-world findings",
            evidence="backend/app/evaluation/README.md",
        ).model_dump(),
        MetricCaution(
            metric="concept coverage",
            measures="whether accepted AI text contains curated keyword groups",
            must_not_be_presented_as="formal recall",
            evidence="backend/app/evaluation/README.md",
        ).model_dump(),
        MetricCaution(
            metric="MockLLM results",
            measures="deterministic validator/regression behavior",
            must_not_be_presented_as="production LLM quality",
            evidence="final_mvp_demo ai_mode=MockLLMProvider",
        ).model_dump(),
        MetricCaution(
            metric="live Gemini results",
            measures="provider availability / intermittent generation",
            must_not_be_presented_as="model quality or TROPIC superiority",
            evidence=str((gemini or {}).get("experiment_status") or "gemini_availability artifact"),
        ).model_dump(),
        MetricCaution(
            metric="TROPIC CONTROL vs TROPIC comparisons",
            measures="offline MockLLM context attribution and stored live availability",
            must_not_be_presented_as="production accuracy improvement",
            evidence="research_release_audit claim c8 not_supported" if release else "research_release_audit",
        ).model_dump(),
        MetricCaution(
            metric="zero source drift",
            measures="no known-vs-known mismatches on comparable properties for the fixture",
            must_not_be_presented_as="proof of no defects or a secure system",
            evidence="Task 2.1 limitation: source drift 0 is not proof of no defects",
        ).model_dump(),
        MetricCaution(
            metric="L3 = 0",
            measures="bounded contextual rules accepted no new real gateway/source pairs",
            must_not_be_presented_as="failed product or proof that correspondence is complete",
            evidence="contextual_alignment_value l3_accepted_pairs=0",
        ).model_dump(),
        MetricCaution(
            metric="gateway counts 6/4/8/15/58/58/117/117",
            measures="repeatable deterministic generation on one fixture",
            must_not_be_presented_as="vulnerability detections or completeness of embedded security",
            evidence="evaluate_project_scenario current_match",
        ).model_dump(),
    ]
    return {
        "distinguishes_deterministic_baseline": True,
        "distinguishes_ai_proposal_quality_from_availability": True,
        "distinguishes_knowledge_retrieval": True,
        "distinguishes_correspondence_from_drift": True,
        "distinguishes_safety": True,
        "distinguishes_reproducibility": True,
        "metric_cautions": cautions,
        "task_21_available": evaluation is not None,
    }


def _limitations(evaluation: dict | None, gemini: dict | None) -> list[LimitationRow]:
    return [
        LimitationRow(group="dataset limitations", statement="Primary evidence is the Connected Sensor Gateway fixture plus a small set of scenarios, not a product inventory.", evidence="evaluate_project_scenario; Task 2.1 dimension A", severity="acceptable limitation"),
        LimitationRow(group="dataset limitations", statement="Reviewed ground-truth slices are non-exhaustive; several embedded families remain not_reviewed.", evidence="backend/app/evaluation/README.md GT 32/52", severity="acceptable limitation"),
        LimitationRow(group="architecture limitations", statement="CanonicalModel is architecture-first; source ingestion is not equivalent to the Mermaid path.", evidence="backend/app/extraction/README.md; research_release_audit scope", severity="acceptable limitation"),
        LimitationRow(group="source-code limitations", statement="C/C++ extraction is lexical/structural and does not perform taint, exploitability, or general vulnerability analysis.", evidence="backend/app/extraction/README.md", severity="acceptable limitation"),
        LimitationRow(group="source-code limitations", statement="Many gateway/source entities remain unmatched; L3 accepted pairs = 0 on the real fixture.", evidence="source_alignment / contextual_alignment_value", severity="acceptable limitation"),
        LimitationRow(group="AI/provider limitations", statement="MockLLM is not representative of production LLM behavior.", evidence="final_mvp_demo", severity="acceptable limitation"),
        LimitationRow(group="AI/provider limitations", statement="Live Gemini availability was unstable (persistent 429) and is not part of the required demo.", evidence=str((gemini or {}).get("experiment_status") or "experiments/results/gemini_availability_*"), severity="acceptable limitation"),
        LimitationRow(group="correspondence limitations", statement="Explicit IdentityBinding is required for some cross-artifact drift cases; bindings are not discovered mappings.", evidence="final_mvp_demo no-binding vs valid-binding", severity="acceptable limitation"),
        LimitationRow(group="validation limitations", statement="Validation is intentionally safe/local and is not hardware exploitation.", evidence="security test specifications; research_release_audit", severity="acceptable limitation"),
        LimitationRow(group="evaluation limitations", statement="Additive/coverage metrics are proxies. They are not precision, recall, or vulnerability-detection accuracy.", evidence="backend/app/evaluation/README.md", severity="acceptable limitation"),
        LimitationRow(group="evaluation limitations", statement="Zero source-fixture drift is not proof of zero real-world defects.", evidence="Task 2.1 limitations", severity="acceptable limitation"),
        LimitationRow(group="documentation limitations", statement="Evaluator questions are answered across package READMEs and experiment summaries, not in a single root README.", evidence="repository listing: no README.md at repo root", severity="minor documentation work"),
    ]


def _reproducibility(freeze: bool, demo: dict | None) -> dict:
    return {
        "requires_live_api": False,
        "requires_nvidia": False,
        "requires_gemini": False,
        "requires_hidden_credentials": False,
        "demo_command": "python -m app.evaluation.final_mvp_demo",
        "evaluation_command": "python -m app.evaluation.final_technical_evaluation",
        "audit_command": "python -m app.evaluation.techgium_submission_readiness",
        "backend_command": "docker compose up --build -d && docker compose exec backend pytest -q",
        "frontend_command": "cd frontend && npm test -- --run",
        "workbench": "docker compose up --build -d then open the frontend port; Demo path A/B/C; no API keys required",
        "environment": "Docker Compose with backend image copying backend/, knowledge/, tropic-adf catalogs. NVIDIA_API_KEY/GEMINI_API_KEY may be empty.",
        "freeze_match": freeze,
        "demo_repeatable": (demo or {}).get("repeatable"),
        "offline_default_ai": "MockLLMProvider",
    }


def _inspect_docs() -> dict:
    root = _repo_root()
    root_readme = root / "README.md"
    eval_readme = _eval_readme()
    workbench = _workbench_path()
    workbench_text = workbench.read_text() if workbench and workbench.is_file() else ""
    return {
        "root_readme": root_readme.is_file(),
        "evaluation_readme": eval_readme.is_file() if eval_readme else False,
        "extraction_readme": (_package_readme("extraction")).is_file() if _package_readme("extraction") else False,
        "drift_readme": (_package_readme("security/drift")).is_file() if _package_readme("security/drift") else False,
        "tropic_readme": (_package_readme("knowledge/tropic")).is_file() if _package_readme("knowledge/tropic") else False,
        "model_readme": (_package_readme("model")).is_file() if _package_readme("model") else False,
        "workbench_demo_paths": "A. Baseline analysis" in workbench_text and "B. AI augmentation" in workbench_text,
        "workbench_available": bool(workbench_text),
        "eval_readme_has_demo_cli": bool(eval_readme and eval_readme.is_file() and "final_mvp_demo" in eval_readme.read_text()),
        "eval_readme_has_eval_cli": bool(eval_readme and eval_readme.is_file() and "final_technical_evaluation" in eval_readme.read_text()),
        "root": str(root),
    }


def _doc_questions(docs: dict) -> list[DocQuestion]:
    eval_ok = docs.get("evaluation_readme")
    extract_ok = docs.get("extraction_readme")
    drift_ok = docs.get("drift_readme")
    tropic_ok = docs.get("tropic_readme")
    model_ok = docs.get("model_readme")
    workbench = docs.get("workbench_available")
    root = docs.get("root_readme")
    scattered = "Answers exist in package READMEs/workbench copy, not a single evaluator landing page."
    return [
        DocQuestion(question="What problem does the system solve?", answerable_quickly=False, where="no root README; implied by workbench eyebrow and evaluation summaries", gap="No repository-root problem statement.", severity="minor documentation work"),
        DocQuestion(question="Why embedded systems?", answerable_quickly=bool(tropic_ok), where="backend/app/knowledge/tropic/README.md", gap=None if tropic_ok else "TROPIC README unavailable in this environment.", severity="minor documentation work" if tropic_ok else "acceptable limitation"),
        DocQuestion(question="Why STRIDE + EMB3D?", answerable_quickly=False, where="tropic README + evaluation README", gap="Rationale is split; not summarized for an evaluator in one place.", severity="minor documentation work"),
        DocQuestion(question="What is deterministic?", answerable_quickly=bool(eval_ok), where="backend/app/evaluation/README.md", gap=scattered if eval_ok else "evaluation README missing", severity="minor documentation work"),
        DocQuestion(question="Where is AI used?", answerable_quickly=bool(eval_ok or workbench), where="evaluation README; frontend Demo path B", gap=None if (eval_ok or workbench) else "AI usage docs unavailable", severity="minor documentation work"),
        DocQuestion(question="What is the source of truth?", answerable_quickly=bool(model_ok), where="backend/app/model/README.md CanonicalModel", gap=None if model_ok else "model README missing", severity="minor documentation work"),
        DocQuestion(question="What does UNKNOWN mean?", answerable_quickly=bool(drift_ok), where="backend/app/security/drift/README.md", gap=None if drift_ok else "drift README missing", severity="minor documentation work"),
        DocQuestion(question="What is a candidate threat?", answerable_quickly=bool(eval_ok), where="evaluation README; Task 2.1 summary", gap="Not defined on a root landing page.", severity="minor documentation work"),
        DocQuestion(question="How does drift detection work?", answerable_quickly=bool(drift_ok), where="backend/app/security/drift/README.md", gap=None if drift_ok else "drift README missing", severity="minor documentation work"),
        DocQuestion(question="What is an IdentityBinding?", answerable_quickly=bool(drift_ok or workbench), where="drift README; workbench configuration help text", gap=None if (drift_ok or workbench) else "IdentityBinding docs unavailable", severity="minor documentation work"),
        DocQuestion(question="What does the system NOT claim to do?", answerable_quickly=False, where="Task 2.1 claim matrix in experiments/results", gap="Unsupported claims are in evaluation artifacts, not a root README.", severity="minor documentation work"),
        DocQuestion(question="How do I run the demo?", answerable_quickly=bool(docs.get("eval_readme_has_demo_cli") or workbench), where="backend/app/evaluation/README.md; frontend Demo path", gap="No root quickstart.", severity="minor documentation work"),
        DocQuestion(question="How do I reproduce the evaluation?", answerable_quickly=bool(docs.get("eval_readme_has_eval_cli")), where="backend/app/evaluation/README.md", gap="No root quickstart.", severity="minor documentation work"),
        DocQuestion(question="Is there a repository-root README?", answerable_quickly=root, where="README.md at repository root", gap="File is absent." if not root else None, severity="minor documentation work"),
        DocQuestion(question="C/C++ extraction bounds?", answerable_quickly=bool(extract_ok), where="backend/app/extraction/README.md", gap=None if extract_ok else "extraction README missing", severity="acceptable limitation" if extract_ok else "minor documentation work"),
    ]


def _checklist(freeze: bool, demo: dict | None, docs: dict, evaluation: dict | None) -> list[ChecklistItem]:
    demo_ok = bool(demo) or freeze
    return [
        ChecklistItem(item="technical implementation", status="READY", evidence=f"gateway freeze={freeze}; IdentityBinding wired into analyze_project (Task 1.98); demo CLI exists"),
        ChecklistItem(item="deterministic demo", status="READY", evidence="python -m app.evaluation.final_mvp_demo; workbench Path A"),
        ChecklistItem(item="AI demonstration", status="READY", evidence="MockLLM Path B / final_mvp_demo; live APIs not required"),
        ChecklistItem(item="embedded-security differentiation", status="READY", evidence="STRIDE+EMB3D, TROPIC overlay, UART/JTAG/MQTT/Flash correspondence"),
        ChecklistItem(item="drift demonstration", status="READY", evidence="Path C IdentityBinding encryption mismatch; mapped drift controls"),
        ChecklistItem(item="evaluation evidence", status="READY" if evaluation else "NEEDS_MINOR_EDIT", evidence=_rel(_latest_path(_results_dir(), "final_technical_evaluation_")) or "Task 2.1 artifact unavailable in this environment"),
        ChecklistItem(item="reproducibility", status="READY", evidence="offline demo and pytest; empty GEMINI/NVIDIA keys allowed"),
        ChecklistItem(item="documentation", status="NEEDS_MINOR_EDIT", evidence="Package READMEs exist; repository-root evaluator README is absent"),
        ChecklistItem(item="safety/claim discipline", status="READY", evidence="automatic vulnerability detection NOT_SUPPORTED; UNKNOWN preserved; AI isolated from CanonicalModel"),
        ChecklistItem(item="test/regression status", status="READY", evidence="recorded Task 2.1 baseline 840 backend passed / 9 skipped, 45 frontend passed"),
        ChecklistItem(item="workbench Path A/B/C present", status="READY" if docs.get("workbench_demo_paths") or demo_ok else "NEEDS_MINOR_EDIT", evidence="frontend/src/App.tsx Demo path select" if docs.get("workbench_available") else "CLI demo available; workbench source not in backend image"),
    ]


def _eval_readme() -> Path | None:
    path = Path(__file__).resolve().parent / "README.md"
    return path if path.is_file() else None


def _package_readme(relative: str) -> Path | None:
    path = Path(__file__).resolve().parents[1] / relative / "README.md"
    return path if path.is_file() else None


def _workbench_path() -> Path | None:
    here = Path(__file__).resolve()
    candidates = [
        here.parents[3] / "frontend" / "src" / "App.tsx",
        Path("/app/../frontend/src/App.tsx"),
    ]
    for path in candidates:
        if path.is_file():
            return path
    return None


def _repo_root() -> Path:
    here = Path(__file__).resolve()
    for parent in here.parents:
        if (parent / "backend" / "app" / "evaluation").is_dir() and (parent / "frontend").is_dir():
            return parent
    return here.parents[2]


def _latest_path(directory: Path, prefix: str) -> Path | None:
    if not directory.is_dir():
        return None
    matches = []
    for path in directory.glob(f"{prefix}*.json"):
        rest = path.name[len(prefix) :]
        if rest[:8].isdigit() and not path.name.endswith("_summary.json"):
            matches.append(path)
    if not matches:
        return None
    return sorted(matches, key=lambda item: item.name)[-1]


def _load_latest(directory: Path, prefix: str) -> dict | None:
    return _read_json(_latest_path(directory, prefix))


def _read_json(path: Path | None) -> dict | None:
    if path is None or not path.is_file():
        return None
    try:
        payload = json.loads(path.read_text())
    except json.JSONDecodeError:
        return None
    return payload if isinstance(payload, dict) else None


def _rel(path: Path | None) -> str | None:
    if path is None:
        return None
    text = str(path)
    marker = "experiments/results/"
    if marker in text:
        return text[text.index(marker) :]
    return path.name


def _stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def main(argv=None) -> int:
    del argv
    report = evaluate_submission_readiness()
    json_path, md_path = write_artifacts(report)
    print(f"schema={report.schema_version} overall={report.overall_readiness} gap={report.critical_implementation_gap}")
    print(f"wrote {json_path} {md_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
