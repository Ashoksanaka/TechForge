"""Task 2.0: single deterministic MVP demonstration path.

Reuses analyze_project, MockLLMProvider, IdentityBinding overlay, and
align_and_compare. Does not add alignment, threat, or compare_drift semantics.
"""

from __future__ import annotations

import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from app.api.services.project import analyze_project
from app.evaluation.dataset.loader import load_architecture_text, load_scenario
from app.evaluation.project_ai_evaluation import mixed_mock_for
from app.evaluation.project_evaluation import GATEWAY_EXPECTED_COUNTS, GATEWAY_REFERENCE_VERSION, GATEWAY_SCENARIO_ID, pipeline_counts
from app.evaluation.source_alignment_evaluation import _embedded_probe, _gateway_architecture, _results_dir
from app.extraction.configuration import ConfigurationArtifact, ConfigurationInterface, IdentityBinding
from app.model.enums import SecurityStatus, SourceType
from app.model.project import ProjectAnalysisResult
from app.security.drift.source_alignment import align_and_compare

SCHEMA_VERSION = "final_mvp_demo_v1"
HANDLER = """flowchart LR
    Handler[HTTPS Handler]
    Cloud[Cloud]
    Handler --> Cloud
"""
EXPECTED = (6, 4, 8, 15, 58, 58, 117, 117)


class CheckRow(BaseModel):
    model_config = ConfigDict(extra="forbid")

    case_id: str
    passed: bool
    detail: str


class DemoReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    task: str = "2.0"
    timestamp: str
    revision: str | None = None
    scenario: str
    pipeline_mode: str
    demo_entry_point: str
    canonical_model_summary: dict
    attack_surface_summary: dict
    threat_summary: dict
    attack_tree_summary: dict
    security_test_summary: dict
    validation_summary: dict
    ai_status: dict
    drift_status: dict
    provenance_summary: dict
    evaluation_status: dict
    deterministic_counts: tuple[int, int, int, int, int, int, int, int]
    ai_mode: str
    drift_mode: str
    binding_mode: str
    acceptance_checks: list[CheckRow]
    provenance_checks: list[CheckRow]
    test_results: dict
    pass_fail_status: str
    production_semantics_changed: bool
    secrets_absent: bool
    repeatable: bool
    notes: list[str] = Field(default_factory=list)


def evaluate_final_mvp_demo() -> DemoReport:
    first = _build()
    second = _build()
    left = first.model_dump(mode="json")
    right = second.model_dump(mode="json")
    left.pop("timestamp")
    right.pop("timestamp")
    first.repeatable = left == right
    if not first.repeatable:
        first.pass_fail_status = "FAIL"
    first.timestamp = _stamp()
    return first


def write_artifacts(report: DemoReport, directory: Path | None = None) -> tuple[Path, Path]:
    directory = directory or _results_dir()
    directory.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    json_path = directory / f"final_mvp_demo_{stamp}.json"
    md_path = directory / f"final_mvp_demo_{stamp}_summary.md"
    json_path.write_text(json.dumps(report.model_dump(mode="json"), indent=2) + "\n")
    md_path.write_text(format_summary(report))
    return json_path, md_path


def format_summary(report: DemoReport) -> str:
    return "\n".join(
        [
            "# Final MVP demo (Task 2.0)",
            "",
            f"schema={report.schema_version} status={report.pass_fail_status} repeatable={report.repeatable}",
            f"entry={report.demo_entry_point}",
            f"revision={report.revision}",
            "",
            "## Workflow",
            "",
            "Architecture → Canonical System Model → Attack Surface → STRIDE + EMB3D candidate threats →",
            "Attack Trees → Security Tests → Optional AI Proposals → Optional Implementation Artifact →",
            "Explicit Correspondence → Drift Findings → Evidence/Provenance",
            "",
            f"baseline_counts={report.deterministic_counts}",
            f"ai_mode={report.ai_mode} accepted_threats={report.ai_status.get('accepted_threats')}",
            f"drift_valid_findings={report.drift_status.get('valid_binding_findings')}",
            f"provenance_complete={report.provenance_summary.get('complete')}",
            "",
            "Candidate threats are not confirmed findings. Drift findings are property mismatches, not exploits.",
            "UNKNOWN is not treated as disabled. Security tests remain specifications until the validation harness runs.",
            "",
            f"production_semantics_changed={report.production_semantics_changed}",
            *(f"- {item.case_id}: {'PASS' if item.passed else 'FAIL'} {item.detail}" for item in report.acceptance_checks),
            "",
            *(f"- {note}" for note in report.notes),
            "",
        ]
    )


def _build() -> DemoReport:
    spec = load_scenario(GATEWAY_SCENARIO_ID)
    text = load_architecture_text(spec)
    baseline = analyze_project(text, intended_artifact_name=spec.architecture_file)
    counts = pipeline_counts(baseline.analysis)
    tuple_counts = (
        counts.component_count,
        counts.interface_count,
        counts.data_flow_count,
        counts.attack_surface_count,
        counts.threat_count,
        counts.attack_tree_count,
        counts.security_test_count,
        counts.validation_result_count,
    )
    freeze = tuple_counts == EXPECTED
    llm = mixed_mock_for(baseline.analysis)
    ai = analyze_project(text, intended_artifact_name=spec.architecture_file, run_ai=True, llm=llm)
    none = analyze_project(HANDLER, observed_configuration=_artifact(), observed_source_type=SourceType.configuration)
    valid = analyze_project(
        HANDLER,
        observed_configuration=_artifact(bindings=True),
        observed_source_type=SourceType.configuration,
    )
    unresolved = analyze_project(
        HANDLER,
        observed_configuration=_artifact(bindings=True, impl="missing"),
        observed_source_type=SourceType.configuration,
    )
    unknown = analyze_project(
        HANDLER,
        observed_configuration=_artifact(bindings=True, encrypted="unknown"),
        observed_source_type=SourceType.configuration,
    )
    finding = valid.drift_findings[0] if valid.drift_findings else None
    source_align, source_drift = align_and_compare(_gateway_architecture(), _embedded_probe())
    attack_same = (
        pipeline_counts(none.analysis).threat_count == pipeline_counts(valid.analysis).threat_count
        and pipeline_counts(none.analysis).attack_surface_count == pipeline_counts(valid.analysis).attack_surface_count
    )
    provenance_ok = bool(
        finding
        and finding.architecture_entity_id
        and finding.implementation_entity_id
        and finding.identity_binding_id
        and finding.architecture_evidence_id
        and finding.implementation_evidence_id
        and finding.identity_binding_evidence_ids
        and finding.expected
        and finding.observed
        and finding.reason
        and finding.status
    )
    accepted = len(ai.ai_proposals.threat_proposals) if ai.ai_proposals else 0
    rejected = len(ai.ai_rejected_proposals)
    checks = [
        CheckRow(case_id="A_baseline", passed=freeze, detail=str(tuple_counts)),
        CheckRow(
            case_id="B_ai_mock",
            passed=ai.ai_enabled and ai.ai_output_status != "provider_failed" and pipeline_counts(ai.analysis).model_dump() == counts.model_dump(),
            detail=f"status={ai.ai_output_status} accepted_threats={accepted} rejected={rejected}",
        ),
        CheckRow(case_id="C_no_binding", passed=len(none.drift_findings) == 0, detail=str(len(none.drift_findings))),
        CheckRow(
            case_id="D_valid_binding",
            passed=len(valid.drift_findings) == 1 and finding is not None and finding.property_name == "encryption",
            detail=finding.property_name if finding else "none",
        ),
        CheckRow(case_id="E_unresolved", passed=len(unresolved.drift_findings) == 0, detail=str(len(unresolved.drift_findings))),
        CheckRow(case_id="F_unknown", passed=len(unknown.drift_findings) == 0, detail=str(len(unknown.drift_findings))),
        CheckRow(case_id="attack_model_isolation", passed=attack_same, detail="bindings do not change surfaces/threats"),
        CheckRow(case_id="source_fixture_no_binding_drift", passed=len(source_drift) == 0, detail=str(len(source_drift))),
    ]
    provenance_checks = [
        CheckRow(case_id="binding_provenance", passed=provenance_ok, detail=finding.identity_binding_id if finding else "missing"),
    ]
    dump = json.dumps(
        {
            "baseline": _safe_result(baseline),
            "ai": _safe_result(ai),
            "valid": _safe_result(valid),
        }
    ).lower()
    secrets = not any(
        token in dump
        for token in ("nvidia_api_key", "gemini_api_key", "api_key=", '"api_key"', "authorization: bearer")
    )
    all_pass = all(item.passed for item in checks) and all(item.passed for item in provenance_checks) and secrets
    expected = GATEWAY_EXPECTED_COUNTS[(GATEWAY_SCENARIO_ID, GATEWAY_REFERENCE_VERSION)]
    return DemoReport(
        timestamp=_stamp(),
        revision=_revision(),
        scenario=GATEWAY_SCENARIO_ID,
        pipeline_mode="analyze_project",
        demo_entry_point="python -m app.evaluation.final_mvp_demo",
        canonical_model_summary={
            "components": counts.component_count,
            "interfaces": counts.interface_count,
            "data_flows": counts.data_flow_count,
            "system": baseline.analysis.system.name,
        },
        attack_surface_summary={"count": counts.attack_surface_count, "ids": [item.id for item in baseline.analysis.attack_surfaces[:5]]},
        threat_summary={
            "count": counts.threat_count,
            "label": "candidate threat",
            "frameworks": sorted({item.framework.value for item in baseline.analysis.threats}),
        },
        attack_tree_summary={"count": counts.attack_tree_count},
        security_test_summary={"count": counts.security_test_count, "status": "specifications; not hardware execution"},
        validation_summary={"count": counts.validation_result_count, "harness": "safe local validation"},
        ai_status={
            "mode": "MockLLMProvider",
            "ai_enabled": ai.ai_enabled,
            "ai_output_status": ai.ai_output_status,
            "accepted_threats": accepted,
            "accepted_paths": len(ai.ai_proposals.attack_path_proposals) if ai.ai_proposals else 0,
            "accepted_tests": len(ai.ai_proposals.test_proposals) if ai.ai_proposals else 0,
            "rejected": rejected,
            "label": "AI proposal; accepted/rejected; evidence-backed; not a confirmed finding",
            "deterministic_counts_unchanged": pipeline_counts(ai.analysis).model_dump() == expected,
        },
        drift_status={
            "source_fixture_findings": len(source_drift),
            "source_l1_l2": sorted(
                {
                    token
                    for token in ("MQTT", "JTAG", "UART", "Flash")
                    if any(token in (item.architecture_entity_id or "") for item in source_align.matches)
                }
            ),
            "no_binding_findings": len(none.drift_findings),
            "valid_binding_findings": len(valid.drift_findings),
            "unresolved_findings": len(unresolved.drift_findings),
            "unknown_findings": len(unknown.drift_findings),
            "presentation": "drift finding between expected and observed security properties",
        },
        provenance_summary={
            "complete": provenance_ok,
            "architecture_entity_id": finding.architecture_entity_id if finding else None,
            "implementation_entity_id": finding.implementation_entity_id if finding else None,
            "identity_binding_id": finding.identity_binding_id if finding else None,
            "architecture_evidence_id": finding.architecture_evidence_id if finding else None,
            "implementation_evidence_id": finding.implementation_evidence_id if finding else None,
            "identity_binding_evidence_ids": list(finding.identity_binding_evidence_ids) if finding else [],
            "expected": finding.expected if finding else None,
            "observed": finding.observed if finding else None,
        },
        evaluation_status={"acceptance": "PASS" if all_pass else "FAIL", "not_accuracy": True},
        deterministic_counts=tuple_counts,
        ai_mode="MockLLMProvider (default; live Gemini/NVIDIA not required)",
        drift_mode="configuration IdentityBinding overlay + gateway vs embedded_probe control",
        binding_mode="optional explicit 1:1 ConfigurationArtifact.identity_bindings",
        acceptance_checks=checks,
        provenance_checks=provenance_checks,
        test_results={"backend": "see compose pytest", "frontend": "see vitest"},
        pass_fail_status="PASS" if all_pass else "FAIL",
        production_semantics_changed=False,
        secrets_absent=secrets,
        repeatable=False,
        notes=[
            "Demo consolidates existing analyze_project; it does not add correspondence intelligence.",
            "Live providers remain optional and must not fail the deterministic demo.",
        ],
    )


def _artifact(*, bindings: bool = False, impl: str = "handle_request__interface", encrypted: str = "disabled") -> ConfigurationArtifact:
    records = []
    if bindings:
        records = [
            IdentityBinding(
                architecture_entity_id="Handler__interface",
                implementation_entity_id=impl,
                implementation_kind="interface",
            )
        ]
    return ConfigurationArtifact(
        interfaces=[
            ConfigurationInterface(
                id="handle_request__interface",
                protocol="HTTPS",
                encrypted=SecurityStatus(encrypted),
            )
        ],
        identity_bindings=records,
    )
    records = []
    if bindings:
        records = [
            IdentityBinding(
                architecture_entity_id="Handler__interface",
                implementation_entity_id=impl,
                implementation_kind="interface",
            )
        ]
    return ConfigurationArtifact(
        interfaces=[ConfigurationInterface(id="handle_request__interface", protocol="HTTPS", encrypted=encrypted)],
        identity_bindings=records,
    )


def _safe_result(result: ProjectAnalysisResult) -> dict:
    payload = result.model_dump(mode="json")
    payload.pop("analysis", None)
    return payload


def _revision() -> str | None:
    root = Path(__file__).resolve().parents[3]
    try:
        completed = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=root,
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if completed.returncode != 0:
        return None
    value = completed.stdout.strip()
    return value or None


def _stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def main(argv=None) -> int:
    del argv
    report = evaluate_final_mvp_demo()
    json_path, md_path = write_artifacts(report)
    print(f"schema={report.schema_version} status={report.pass_fail_status} freeze={report.deterministic_counts}")
    print(f"wrote {json_path} {md_path}")
    return 0 if report.pass_fail_status == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
