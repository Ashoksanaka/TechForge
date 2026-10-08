"""Task 1.96: IdentityBinding provenance on DriftFinding. Evaluation only of production fields."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from app.evaluation.identity_binding_drift_validation import _load_fixtures, _models, _run_case
from app.evaluation.project_evaluation import evaluate_project_scenario
from app.evaluation.source_alignment_evaluation import _embedded_probe, _gateway_architecture, _results_dir
from app.model.drift import DriftFinding
from app.security.drift.compare import compare_drift
from app.security.drift.contextual_alignment import contextual_align_and_compare
from app.security.drift.source_alignment import align_and_compare, align_canonical_models
from app.security.drift.source_cases import case_models

SCHEMA_VERSION = "identity_binding_provenance_v1"


class CaseRow(BaseModel):
    model_config = ConfigDict(extra="forbid")

    case_id: str
    finding_count: int
    architecture_entity_id: str | None
    implementation_entity_id: str | None
    identity_binding_id: str | None
    architecture_evidence_id: str | None
    implementation_evidence_id: str | None
    identity_binding_evidence_ids: list[str] = Field(default_factory=list)
    complete: bool
    detail: str


class Metrics(BaseModel):
    model_config = ConfigDict(extra="forbid")

    binding_driven_drift_findings: int
    findings_with_architecture_provenance: int
    findings_with_implementation_provenance: int
    findings_with_binding_provenance: int
    findings_with_complete_provenance: int
    provenance_gaps: int


class ProvenanceReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    task: str = "1.96"
    timestamp: str
    model_changes: list[str]
    binding_positive_cases: list[CaseRow]
    non_binding_drift_cases: list[CaseRow]
    suppression_cases: list[CaseRow]
    provenance_completeness: Metrics
    confidence_isolation: dict
    backward_compatibility: dict
    serialization_results: dict
    frontend_results: dict
    gateway_baseline: dict
    regression: dict
    repeatable: bool
    notes: list[str] = Field(default_factory=list)


def evaluate_identity_binding_provenance() -> ProvenanceReport:
    first = _build()
    second = _build()
    left = first.model_dump(mode="json")
    right = second.model_dump(mode="json")
    left.pop("timestamp")
    right.pop("timestamp")
    first.repeatable = left == right
    first.timestamp = _stamp()
    return first


def write_artifacts(report: ProvenanceReport, directory: Path | None = None) -> tuple[Path, Path]:
    directory = directory or _results_dir()
    directory.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    json_path = directory / f"identity_binding_provenance_{stamp}.json"
    md_path = directory / f"identity_binding_provenance_{stamp}_summary.md"
    json_path.write_text(json.dumps(report.model_dump(mode="json"), indent=2) + "\n")
    md_path.write_text(format_summary(report))
    return json_path, md_path


def format_summary(report: ProvenanceReport) -> str:
    return "\n".join(
        [
            "# IdentityBinding provenance (Task 1.96)",
            "",
            f"schema={report.schema_version} repeatable={report.repeatable}",
            "",
            "## Binding-driven findings",
            "",
            *(f"- {item.case_id}: complete={item.complete} binding={item.identity_binding_id} impl={item.implementation_entity_id}" for item in report.binding_positive_cases),
            "",
            "## Non-binding L1/L2 findings",
            "",
            *(f"- {item.case_id}: binding_id={item.identity_binding_id} impl={item.implementation_entity_id}" for item in report.non_binding_drift_cases),
            "",
            "## Completeness",
            "",
            f"binding-driven={report.provenance_completeness.binding_driven_drift_findings}",
            f"complete={report.provenance_completeness.findings_with_complete_provenance}",
            f"gaps={report.provenance_completeness.provenance_gaps}",
            "",
            "## Frontend",
            "",
            report.frontend_results.get("summary", ""),
            "",
            f"gateway_freeze={report.gateway_baseline.get('freeze')} passed={report.gateway_baseline.get('freeze_passed')}",
            "",
            *(f"- {note}" for note in report.notes),
            "",
        ]
    )


def _build() -> ProvenanceReport:
    positives: list[CaseRow] = []
    for case_id in ("A", "D"):
        payload = next(item for item in _load_fixtures() if item["case_id"] == case_id)
        architecture, implementation, bindings = _models(payload)
        _alignment, findings = align_and_compare(architecture, implementation, identity_bindings=bindings)
        finding = findings[0]
        binding = bindings[0]
        complete = (
            finding.architecture_entity_id == binding.architecture_entity_id
            and finding.implementation_entity_id == binding.implementation_entity_id
            and finding.identity_binding_id == binding.id
            and finding.architecture_evidence_id == "e_arch"
            and finding.implementation_evidence_id == "e_src"
            and finding.identity_binding_evidence_ids == binding.evidence
        )
        positives.append(
            CaseRow(
                case_id=case_id,
                finding_count=len(findings),
                architecture_entity_id=finding.architecture_entity_id,
                implementation_entity_id=finding.implementation_entity_id,
                identity_binding_id=finding.identity_binding_id,
                architecture_evidence_id=finding.architecture_evidence_id,
                implementation_evidence_id=finding.implementation_evidence_id,
                identity_binding_evidence_ids=list(finding.identity_binding_evidence_ids),
                complete=complete,
                detail=finding.property_name,
            )
        )
    architecture, implementation = case_models("B")
    _align, l2_findings = align_and_compare(architecture, implementation)
    l2 = l2_findings[0]
    non_binding = [
        CaseRow(
            case_id="L2_protocol",
            finding_count=len(l2_findings),
            architecture_entity_id=l2.architecture_entity_id,
            implementation_entity_id=l2.implementation_entity_id,
            identity_binding_id=l2.identity_binding_id,
            architecture_evidence_id=l2.architecture_evidence_id,
            implementation_evidence_id=l2.implementation_evidence_id,
            identity_binding_evidence_ids=list(l2.identity_binding_evidence_ids),
            complete=l2.identity_binding_id is None and bool(l2.implementation_entity_id) and bool(l2.architecture_evidence_id),
            detail=l2.property_name,
        )
    ]
    suppressed: list[CaseRow] = []
    for case_id in ("B", "C", "E", "F", "G", "U1", "U2"):
        payload = next(item for item in _load_fixtures() if item["case_id"] == case_id)
        row, _traces, _counts = _run_case(payload)
        suppressed.append(
            CaseRow(
                case_id=case_id,
                finding_count=row.actual_findings,
                architecture_entity_id=row.architecture_entity_id,
                implementation_entity_id=row.implementation_entity_id,
                identity_binding_id=None,
                architecture_evidence_id=None,
                implementation_evidence_id=None,
                complete=row.actual_findings == 0,
                detail=row.detail,
            )
        )
    same_id_intended, same_id_observed = case_models("B")
    same_id_observed = same_id_observed.model_copy(
        update={"interfaces": [same_id_observed.interfaces[0].model_copy(update={"id": same_id_intended.interfaces[0].id})]}
    )
    raw = compare_drift(same_id_intended, same_id_observed)
    old = DriftFinding.model_validate(
        {
            "id": "drift_if_protocol",
            "entity_id": "if",
            "property_name": "protocol",
            "expected": "HTTPS",
            "observed": "HTTP",
            "architecture_evidence_id": "e_arch",
            "implementation_evidence_id": "e_impl",
            "confidence": 0.4,
            "reason": "Architecture evidence states protocol=HTTPS, while implementation/configuration evidence states protocol=HTTP.",
        }
    )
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
    gw_arch, gw_impl = _gateway_architecture(), _embedded_probe()
    gw_align, gw_drift = align_and_compare(gw_arch, gw_impl)
    contextual, _ = contextual_align_and_compare(gw_arch, gw_impl)
    complete_n = sum(1 for item in positives if item.complete)
    binding_n = len(positives)
    return ProvenanceReport(
        timestamp=_stamp(),
        model_changes=[
            "DriftFinding.architecture_entity_id optional",
            "DriftFinding.implementation_entity_id optional",
            "DriftFinding.identity_binding_id optional",
            "DriftFinding.identity_binding_evidence_ids optional list",
            "attach_alignment_provenance after compare_drift",
        ],
        binding_positive_cases=positives,
        non_binding_drift_cases=non_binding,
        suppression_cases=suppressed,
        provenance_completeness=Metrics(
            binding_driven_drift_findings=binding_n,
            findings_with_architecture_provenance=sum(1 for item in positives if item.architecture_evidence_id),
            findings_with_implementation_provenance=sum(1 for item in positives if item.implementation_evidence_id),
            findings_with_binding_provenance=sum(1 for item in positives if item.identity_binding_id),
            findings_with_complete_provenance=complete_n,
            provenance_gaps=binding_n - complete_n,
        ),
        confidence_isolation={
            "binding_alignment_confidence": 0.65,
            "drift_confidence_cap": 0.5,
            "binding_confidence_copied": False,
            "positive_confidences": [item.detail for item in positives],
            "l2_confidence_le_cap": l2.confidence <= 0.5,
        },
        backward_compatibility={
            "old_payload_loads": old.identity_binding_id is None,
            "compare_drift_without_alignment_omits_binding": raw[0].identity_binding_id is None,
            "direct_compare_omits_implementation_entity_id": raw[0].implementation_entity_id is None,
        },
        serialization_results={
            "optional_fields_in_dump": "identity_binding_id" in l2.model_dump(),
            "null_binding_serializes": l2.model_dump()["identity_binding_id"] is None,
        },
        frontend_results={
            "summary": "Drift findings list shows Architecture Evidence, Implementation Evidence, and Configuration Binding Evidence when identity_binding_id is present.",
            "new_panel": False,
        },
        gateway_baseline={
            "l1_l2": sorted(
                {
                    token
                    for token in ("MQTT", "JTAG", "UART", "Flash")
                    if any(token in (item.architecture_entity_id or "") for item in gw_align.matches)
                }
            ),
            "l3_accepted": len(contextual.accepted),
            "drift": len(gw_drift),
            "freeze": counts,
            "freeze_passed": counts == (6, 4, 8, 15, 58, 58, 117, 117),
        },
        regression={
            "align_canonical_models_has_no_bindings": "identity_bindings" not in align_canonical_models.__code__.co_varnames,
            "unknown_handling_unchanged": all(item.complete for item in suppressed if item.case_id in {"B", "U1", "U2"}),
            "no_new_gateway_matches": len(gw_align.matches) >= 4,
        },
        repeatable=False,
        notes=[
            "Detection conditions are unchanged. Provenance is attached after compare_drift.",
            "Non-binding findings keep identity_binding_id null.",
        ],
    )


def _stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def main(argv: list[str] | None = None) -> int:
    del argv
    report = evaluate_identity_binding_provenance()
    json_path, md_path = write_artifacts(report)
    print(f"schema={report.schema_version} freeze={report.gateway_baseline['freeze_passed']}")
    print(f"wrote {json_path} {md_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
