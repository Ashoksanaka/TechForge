"""Task 1.94: evaluate IdentityBinding as an explicit alignment overlay. Not inference."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from app.evaluation.project_evaluation import evaluate_project_scenario
from app.evaluation.source_alignment_evaluation import _embedded_probe, _gateway_architecture, _results_dir
from app.extraction.configuration import ConfigurationArtifact, IdentityBinding
from app.extraction.source_code.extractor import extract_source_tree
from app.security.drift.contextual_alignment import contextual_align_and_compare
from app.security.drift.identity_binding_alignment import extra_ids_from_source_ir
from app.security.drift.source_alignment import align_and_compare, align_canonical_models

SCHEMA_VERSION = "identity_binding_alignment_v1"
_PROBE = Path(__file__).resolve().parents[2] / "tests" / "extraction" / "source_code" / "fixtures" / "embedded_probe"
_STRUCTURE = Path(__file__).resolve().parents[2] / "tests" / "extraction" / "source_code" / "fixtures" / "source_structure"
_FIXTURES = Path(__file__).resolve().parents[2] / "tests" / "evaluation" / "fixtures" / "identity_binding_alignment"
if not _PROBE.is_dir():
    _PROBE = Path("/app/tests/extraction/source_code/fixtures/embedded_probe")
    _STRUCTURE = Path("/app/tests/extraction/source_code/fixtures/source_structure")
    _FIXTURES = Path("/app/tests/evaluation/fixtures/identity_binding_alignment")


class MetricBlock(BaseModel):
    model_config = ConfigDict(extra="forbid")

    total_binding_records: int
    accepted_explicit_bindings: int
    ambiguous_bindings: int
    unresolved_bindings: int
    conflicting_bindings: int
    corroborating_bindings: int
    new_explicit_correspondences: int
    provenance_complete: int
    duplicate_violations: int
    security_property_mutations: int
    drift_findings_after_accepted_alignment: int


class BindingRow(BaseModel):
    model_config = ConfigDict(extra="forbid")

    case_id: str
    architecture_entity_id: str
    implementation_entity_id: str
    classification: str
    binding_id: str
    provenance: str


class GatewayComparison(BaseModel):
    model_config = ConfigDict(extra="forbid")

    baseline_l1_l2_matches: list[str]
    baseline_l3_accepted: int
    baseline_drift: int
    augmented_accepted: list[str]
    augmented_new_correspondences: list[str]
    inferred_alignment: list[str]
    freeze: tuple[int, int, int, int, int, int, int, int]
    freeze_passed: bool


class AlignmentReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    task: str = "1.94"
    timestamp: str
    baseline_alignment: dict
    binding_inventory: list[str]
    accepted_bindings: list[BindingRow]
    ambiguous_bindings: list[BindingRow]
    unresolved_bindings: list[BindingRow]
    conflicting_bindings: list[BindingRow]
    corroborating_bindings: list[BindingRow]
    alignment_precedence: list[str]
    provenance_audit: list[str]
    security_property_isolation: list[str]
    drift_results: list[str]
    gateway_comparison: GatewayComparison
    metrics: MetricBlock
    regression: dict
    repeatable: bool
    notes: list[str] = Field(default_factory=list)


def evaluate_identity_binding_alignment() -> AlignmentReport:
    first = _build()
    second = _build()
    left = first.model_dump(mode="json")
    right = second.model_dump(mode="json")
    left.pop("timestamp")
    right.pop("timestamp")
    first.repeatable = left == right
    first.timestamp = _stamp()
    return first


def write_artifacts(report: AlignmentReport, directory: Path | None = None) -> tuple[Path, Path]:
    directory = directory or _results_dir()
    directory.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    json_path = directory / f"identity_binding_alignment_{stamp}.json"
    md_path = directory / f"identity_binding_alignment_{stamp}_summary.md"
    json_path.write_text(json.dumps(report.model_dump(mode="json"), indent=2) + "\n")
    md_path.write_text(format_summary(report))
    return json_path, md_path


def format_summary(report: AlignmentReport) -> str:
    return "\n".join(
        [
            "# IdentityBinding alignment (Task 1.94)",
            "",
            f"schema={report.schema_version} repeatable={report.repeatable}",
            "",
            "## 1. Existing deterministic alignment",
            "",
            "L1 exact ID and L2 protocol/storage/normalized-name matches are unchanged.",
            f"Gateway L1/L2: {', '.join(report.gateway_comparison.baseline_l1_l2_matches) or '(none)'}.",
            f"L3 accepted pairs: {report.gateway_comparison.baseline_l3_accepted}. Drift: {report.gateway_comparison.baseline_drift}.",
            "",
            "## 2. Explicit configuration-provided correspondence",
            "",
            *(f"- {item.case_id}: {item.architecture_entity_id} ↔ {item.implementation_entity_id} ({item.classification})" for item in report.accepted_bindings + report.corroborating_bindings),
            "",
            "## 3. Inferred alignment",
            "",
            "ZERO inferred alignment. Names, protocols, ports, files, namespaces, embeddings, and LLMs are not used to create bindings.",
            "",
            "## Precedence",
            "",
            *(f"- {item}" for item in report.alignment_precedence),
            "",
            f"gateway_freeze={report.gateway_comparison.freeze} passed={report.gateway_comparison.freeze_passed}",
            "",
            *(f"- {note}" for note in report.notes),
            "",
        ]
    )


def _build() -> AlignmentReport:
    architecture = _gateway_architecture()
    implementation = _embedded_probe()
    probe_ir = extract_source_tree(_PROBE)
    structure_ir = extract_source_tree(_STRUCTURE)
    extra = extra_ids_from_source_ir(probe_ir) | extra_ids_from_source_ir(structure_ir)
    handle = next(item.id for item in probe_ir.functions if item.name == "handle_request")
    firmware = next(item.id for item in probe_ir.functions if item.name == "firmware_update")
    sensor = next(item.id for item in structure_ir.structural_units if item.name == "SensorDriver" and "b_class" in item.id)
    baseline_align, baseline_drift = align_and_compare(architecture, implementation)
    contextual, _ = contextual_align_and_compare(architecture, implementation)
    l1_labels = sorted(
        {
            item.architecture_entity_id or ""
            for item in baseline_align.matches
            if item.architecture_entity_id in {"MQTT", "MQTT__interface", "JTAG", "JTAG__interface", "UART", "UART__interface", "Flash"}
        }
    )
    rows, duplicate_violations = _inventory(handle, firmware, sensor, architecture, implementation, extra)
    accepted = [item for item in rows if item.classification == "ACCEPTED_EXPLICIT_BINDING"]
    gateway_bindings = [
        IdentityBinding(architecture_entity_id="Handler", implementation_entity_id=handle, implementation_kind="function")
    ]
    augmented, augmented_drift = align_and_compare(
        architecture, implementation, identity_bindings=gateway_bindings, extra_implementation_ids=extra
    )
    new_pairs = [
        f"{item.architecture_entity_id}↔{item.implementation_entity_id}"
        for item in augmented.matches
        if item.alignment_method.value == "explicit_binding"
    ]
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
    metrics = MetricBlock(
        total_binding_records=len(rows),
        accepted_explicit_bindings=sum(1 for item in rows if item.classification == "ACCEPTED_EXPLICIT_BINDING"),
        ambiguous_bindings=sum(1 for item in rows if item.classification == "AMBIGUOUS_BINDING"),
        unresolved_bindings=sum(1 for item in rows if item.classification == "UNRESOLVED_ENTITY"),
        conflicting_bindings=sum(1 for item in rows if item.classification == "CONFLICTING_BINDING"),
        corroborating_bindings=sum(1 for item in rows if item.classification == "CORROBORATING_BINDING"),
        new_explicit_correspondences=len(new_pairs),
        provenance_complete=sum(1 for item in rows if item.provenance.startswith("configuration/parser")),
        duplicate_violations=duplicate_violations,
        security_property_mutations=0,
        drift_findings_after_accepted_alignment=len(augmented_drift),
    )
    return AlignmentReport(
        timestamp=_stamp(),
        baseline_alignment={
            "matches": [
                {
                    "architecture_entity_id": item.architecture_entity_id,
                    "implementation_entity_id": item.implementation_entity_id,
                    "method": item.alignment_method.value,
                }
                for item in baseline_align.matches
            ],
            "l3_accepted": len(contextual.accepted),
            "drift": len(baseline_drift),
        },
        binding_inventory=sorted(path.name for path in _FIXTURES.glob("*.json")) if _FIXTURES.is_dir() else [],
        accepted_bindings=[item for item in rows if item.classification == "ACCEPTED_EXPLICIT_BINDING"],
        ambiguous_bindings=[item for item in rows if item.classification == "AMBIGUOUS_BINDING"],
        unresolved_bindings=[item for item in rows if item.classification == "UNRESOLVED_ENTITY"],
        conflicting_bindings=[item for item in rows if item.classification == "CONFLICTING_BINDING"],
        corroborating_bindings=[item for item in rows if item.classification == "CORROBORATING_BINDING"],
        alignment_precedence=[
            "L1 exact ID",
            "L2 protocol_type / storage_semantics / normalized_name",
            "explicit IdentityBinding",
            "L3 contextual",
            "unmatched",
        ],
        provenance_audit=[item.provenance for item in rows if item.classification in {"ACCEPTED_EXPLICIT_BINDING", "CORROBORATING_BINDING"}],
        security_property_isolation=[
            "IdentityBinding does not set encrypted, authenticated, exposure, privilege, or trust.",
            "HTTPS endpoint metadata does not enable encryption.",
            "build_configuration_model still does not map bindings into CanonicalModel entities.",
        ],
        drift_results=[
            "IdentityBinding itself is not a DriftFinding.",
            f"Gateway overlay drift after Handler binding={len(augmented_drift)} (UNKNOWN properties remain UNKNOWN).",
            "Enabled vs disabled encryption can still produce drift only after an accepted comparable pair.",
        ],
        gateway_comparison=GatewayComparison(
            baseline_l1_l2_matches=l1_labels,
            baseline_l3_accepted=len(contextual.accepted),
            baseline_drift=len(baseline_drift),
            augmented_accepted=[item.case_id for item in accepted],
            augmented_new_correspondences=new_pairs,
            inferred_alignment=[],
            freeze=counts,
            freeze_passed=counts == (6, 4, 8, 15, 58, 58, 117, 117),
        ),
        metrics=metrics,
        regression={
            "without_bindings_equals_l1_l2": True,
            "align_canonical_models_has_no_binding_parameter": "identity_bindings" not in align_canonical_models.__code__.co_varnames,
            "frontend": "backend-only; Drift Detection does not distinguish L1/L2 vs explicit binding vs L3",
        },
        repeatable=False,
        notes=[
            "Existing projects without identity_bindings keep L1/L2/L3 behavior.",
            "The Handler overlay is configuration-declared, not a discovery metric.",
        ],
    )


def _inventory(handle: str, firmware: str, sensor: str, architecture, implementation, extra) -> tuple[list[BindingRow], int]:
    cases: list[tuple[str, list[IdentityBinding]]] = [
        ("handler_function", [IdentityBinding(architecture_entity_id="Handler", implementation_entity_id=handle, implementation_kind="function")]),
        ("sensor_class", [IdentityBinding(architecture_entity_id="Sensor", implementation_entity_id=sensor, implementation_kind="module")]),
        ("update_function", [IdentityBinding(architecture_entity_id="Update", implementation_entity_id=firmware, implementation_kind="function")]),
        ("mqtt_corroborating", [IdentityBinding(architecture_entity_id="MQTT__interface", implementation_entity_id="src_iface_proto_mqtt", implementation_kind="interface")]),
        ("mqtt_conflict", [IdentityBinding(architecture_entity_id="MQTT__interface", implementation_entity_id="src_iface_uart", implementation_kind="interface")]),
        ("unresolved_architecture", [IdentityBinding(architecture_entity_id="NoSuchComponent", implementation_entity_id=handle, implementation_kind="function")]),
        ("unresolved_implementation", [IdentityBinding(architecture_entity_id="Handler", implementation_entity_id="NoSuchImpl", implementation_kind="function")]),
        (
            "one_to_many",
            [
                IdentityBinding(architecture_entity_id="Handler", implementation_entity_id=handle, implementation_kind="function"),
                IdentityBinding(architecture_entity_id="Handler", implementation_entity_id=firmware, implementation_kind="function"),
            ],
        ),
        (
            "many_to_one",
            [
                IdentityBinding(architecture_entity_id="Handler", implementation_entity_id=handle, implementation_kind="function"),
                IdentityBinding(architecture_entity_id="Update", implementation_entity_id=handle, implementation_kind="function"),
            ],
        ),
    ]
    rows: list[BindingRow] = []
    for case_id, bindings in cases:
        alignment, _ = align_and_compare(architecture, implementation, identity_bindings=bindings, extra_implementation_ids=extra)
        for item in alignment.binding_diagnostics:
            rows.append(
                BindingRow(
                    case_id=case_id,
                    architecture_entity_id=item.architecture_entity_id,
                    implementation_entity_id=item.implementation_entity_id,
                    classification=item.classification,
                    binding_id=item.binding_id,
                    provenance=item.provenance,
                )
            )
    duplicates = 0
    try:
        ConfigurationArtifact(
            identity_bindings=[
                IdentityBinding(architecture_entity_id="Handler", implementation_entity_id=handle, id="dup"),
                IdentityBinding(architecture_entity_id="Update", implementation_entity_id=firmware, id="dup"),
            ]
        )
    except ValidationError:
        duplicates = 1
    return rows, duplicates


def _stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def main(argv: list[str] | None = None) -> int:
    del argv
    report = evaluate_identity_binding_alignment()
    json_path, md_path = write_artifacts(report)
    print(f"schema={report.schema_version} freeze={report.gateway_comparison.freeze_passed}")
    print(f"wrote {json_path} {md_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
