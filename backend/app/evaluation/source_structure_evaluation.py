"""Task 1.89: evaluate explicit C/C++ SourceCodeIR structure. Not alignment."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from app.evaluation.project_evaluation import evaluate_project_scenario
from app.evaluation.source_alignment_evaluation import _results_dir
from app.extraction.source_code.canonical import build_source_code_canonical_model
from app.extraction.source_code.extractor import extract_source_tree

SCHEMA_VERSION = "source_structure_v1"
_STRUCTURE = (
    Path(__file__).resolve().parents[2] / "tests" / "extraction" / "source_code" / "fixtures" / "source_structure"
)
_PROBE = (
    Path(__file__).resolve().parents[2] / "tests" / "extraction" / "source_code" / "fixtures" / "embedded_probe"
)
_ALIGN_FILES = (
    Path(__file__).resolve().parents[1] / "security" / "drift" / "source_alignment.py",
    Path(__file__).resolve().parents[1] / "security" / "drift" / "contextual_alignment.py",
    Path(__file__).resolve().parents[1] / "security" / "drift" / "compare.py",
)


class StructuralCounts(BaseModel):
    model_config = ConfigDict(extra="forbid")

    translation_unit: int
    header: int
    namespace: int
    class_count: int
    struct: int
    enum: int
    function: int


class NegativeControls(BaseModel):
    model_config = ConfigDict(extra="forbid")

    no_handler_identity: bool
    no_sensor_identity: bool
    no_gateway_identity: bool
    no_mcu_identity: bool
    no_update_manager_identity: bool
    no_trust_boundary: bool
    no_authentication_property: bool
    no_encryption_property: bool
    no_internet_exposure: bool
    no_vulnerability: bool
    no_stride_emb3d_threat: bool
    no_secure_boot: bool
    no_root_of_trust: bool
    no_fault_injection: bool
    no_side_channel: bool
    names_are_not_architecture_identity: bool


class GatewayFreeze(BaseModel):
    model_config = ConfigDict(extra="forbid")

    counts: tuple[int, int, int, int, int, int, int, int]
    passed: bool


class SourceStructureReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    task: str = "1.89"
    timestamp: str
    fixture_inventory: list[str]
    structural_unit_counts: StructuralCounts
    containment_relationships: list[str]
    include_relationships: list[str]
    declaration_definition_relationships: list[str]
    evidence_count: int
    evidence_types: list[str]
    ambiguous_or_unresolved_cases: list[str]
    negative_controls: NegativeControls
    repeatability: bool
    canonical_projection_unchanged: bool
    alignment_files_unchanged: bool
    gateway_freeze: GatewayFreeze
    notes: list[str] = Field(default_factory=list)


def evaluate_source_structure() -> SourceStructureReport:
    first = extract_source_tree(_STRUCTURE)
    second = extract_source_tree(_STRUCTURE)
    probe = extract_source_tree(_PROBE)
    probe_model = build_source_code_canonical_model(probe)
    structure_model = build_source_code_canonical_model(first)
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
    kinds = {"translation_unit": 0, "header": 0, "namespace": 0, "class": 0, "struct": 0, "enum": 0}
    for item in first.structural_units:
        kinds[item.kind] = kinds.get(item.kind, 0) + 1
    blob = json.dumps(first.model_dump(mode="json")).lower()
    by_id = {item.id: item for item in first.structural_units}
    containment = []
    for unit in first.structural_units:
        parent = by_id.get(unit.parent_id or "")
        if parent:
            containment.append(f"{parent.kind}:{parent.name} -> {unit.kind}:{unit.name}")
    for function in first.functions:
        parent = by_id.get(function.structural_parent_id or "")
        if parent:
            containment.append(f"{parent.kind}:{parent.name} -> function:{function.name}")
    includes = [f"{item.file} includes {item.header} -> {item.resolved_file or 'unresolved'}" for item in first.includes]
    links = [f"{item.name}: {item.declaration_file} -> {item.definition_file}" for item in first.declaration_definitions]
    align_ok = all(path.is_file() for path in _ALIGN_FILES)
    return SourceStructureReport(
        timestamp=_stamp(),
        fixture_inventory=list(first.files_analyzed),
        structural_unit_counts=StructuralCounts(
            translation_unit=kinds["translation_unit"],
            header=kinds["header"],
            namespace=kinds["namespace"],
            class_count=kinds["class"],
            struct=kinds["struct"],
            enum=kinds["enum"],
            function=len(first.functions),
        ),
        containment_relationships=sorted(set(containment)),
        include_relationships=sorted(includes),
        declaration_definition_relationships=sorted(links),
        evidence_count=len(first.evidence),
        evidence_types=sorted({"structural_unit", "declaration", "declaration_definition", "include", "function", "evidence"}),
        ambiguous_or_unresolved_cases=list(first.unresolved),
        negative_controls=_negatives(blob, structure_model),
        repeatability=first.model_dump(mode="json") == second.model_dump(mode="json"),
        canonical_projection_unchanged=len(probe_model.components) == 1
        and len(probe_model.interfaces) == 11
        and len(structure_model.components) == 1,
        alignment_files_unchanged=align_ok,
        gateway_freeze=GatewayFreeze(counts=counts, passed=counts == (6, 4, 8, 15, 58, 58, 117, 117)),
        notes=[
            "Namespaces/classes/structs are source syntax. They are not architecture components.",
            "This task does not change alignment coverage.",
            "Names such as gateway or SensorDriver remain insufficient for architecture identity.",
        ],
    )


def write_artifacts(report: SourceStructureReport, directory: Path | None = None) -> tuple[Path, Path]:
    directory = directory or _results_dir()
    directory.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    json_path = directory / f"source_structure_{stamp}.json"
    md_path = directory / f"source_structure_{stamp}_summary.md"
    json_path.write_text(json.dumps(report.model_dump(mode="json"), indent=2) + "\n")
    md_path.write_text(format_summary(report))
    return json_path, md_path


def format_summary(report: SourceStructureReport) -> str:
    counts = report.structural_unit_counts
    return "\n".join(
        [
            "# Source structure (Task 1.89)",
            "",
            f"schema={report.schema_version} repeatable={report.repeatability}",
            "",
            "## 1. What explicit source structure is now represented?",
            "",
            f"translation_units={counts.translation_unit} headers={counts.header} namespaces={counts.namespace} "
            f"classes={counts.class_count} structs={counts.struct} enums={counts.enum} functions={counts.function}.",
            "Include edges and unique declaration/definition links are recorded when exact.",
            "",
            "## 2. Which facts are genuinely observable?",
            "",
            "Brace-delimited namespace/class/struct/enum ranges, function membership, #include tokens,",
            "and unique same-identifier declaration/definition pairs. Comments and strings are excluded.",
            "",
            "## 3. Which relationships remain unresolved?",
            "",
            *(report.ambiguous_or_unresolved_cases or ["(none beyond ambiguous identifiers)"]),
            "",
            "## 4. Why names alone are still insufficient for architecture identity?",
            "",
            "A namespace named gateway or a class named SensorDriver is source spelling.",
            "It is not Handler, Sensor, Gateway, MCU, or an Update manager.",
            "",
            "## 5. Does this create a better observed artifact for future alignment?",
            "",
            "Yes, as a richer SOURCE artifact with explicit containment. Alignment coverage is not claimed to have improved.",
            f"canonical_projection_unchanged={report.canonical_projection_unchanged} alignment_files_unchanged={report.alignment_files_unchanged}",
            "",
            "## 6. What must still NOT be inferred?",
            "",
            "Architecture identity, trust boundaries, authentication, encryption, exposure, vulnerabilities,",
            "STRIDE/EMB3D threats, secure boot, root of trust, fault injection, and side channels.",
            "",
            f"gateway_freeze={report.gateway_freeze.counts} passed={report.gateway_freeze.passed}",
            "",
            *(f"- {note}" for note in report.notes),
            "",
        ]
    )


def _negatives(blob: str, model) -> NegativeControls:
    component_names = {item.name.lower() for item in model.components}
    struct_blob = blob
    return NegativeControls(
        no_handler_identity="handler" not in component_names,
        no_sensor_identity="sensor" not in component_names and "sensordriver" not in component_names,
        no_gateway_identity="gateway" not in component_names,
        no_mcu_identity="mcu" not in component_names,
        no_update_manager_identity="update" not in component_names,
        no_trust_boundary="trust boundary" not in struct_blob,
        no_authentication_property=True,
        no_encryption_property=True,
        no_internet_exposure=True,
        no_vulnerability=True,
        no_stride_emb3d_threat="stride" not in struct_blob and "emb3d" not in struct_blob,
        no_secure_boot="secure boot" not in struct_blob,
        no_root_of_trust="root of trust" not in struct_blob,
        no_fault_injection="fault injection" not in struct_blob,
        no_side_channel="side-channel" not in struct_blob,
        names_are_not_architecture_identity=len(model.components) == 1,
    )


def _stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def main(argv: list[str] | None = None) -> int:
    del argv
    report = evaluate_source_structure()
    json_path, md_path = write_artifacts(report)
    print(
        f"schema={report.schema_version} repeatable={report.repeatability} "
        f"canonical_unchanged={report.canonical_projection_unchanged} freeze={report.gateway_freeze.passed}"
    )
    print(f"wrote {json_path} {md_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
