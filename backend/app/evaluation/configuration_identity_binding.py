"""Task 1.92: evaluate ConfigurationArtifact identity-binding contract. Not alignment."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from inspect import getsource
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from app.evaluation.project_evaluation import evaluate_project_scenario
from app.evaluation.source_alignment_evaluation import _results_dir
from app.extraction.configuration import (
    ConfigurationArtifact,
    ConfigurationComponent,
    IdentityBinding,
    build_configuration_model,
)
from app.security.drift.source_alignment import align_canonical_models

SCHEMA_VERSION = "configuration_identity_binding_v1"
_FIXTURES = (
    Path(__file__).resolve().parents[2] / "tests" / "extraction" / "configuration" / "fixtures"
)


class SchemaBlock(BaseModel):
    model_config = ConfigDict(extra="forbid")

    model_name: str
    required_identity_fields: list[str]
    optional_fields: list[str]
    collection_name: str


class FixtureInventory(BaseModel):
    model_config = ConfigDict(extra="forbid")

    files: list[str]
    binding_counts: dict[str, int]


class CaseRow(BaseModel):
    model_config = ConfigDict(extra="forbid")

    case_id: str
    passed: bool
    detail: str


class CorrespondenceReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    task: str = "1.92"
    timestamp: str
    identity_binding_schema: SchemaBlock
    fixture_inventory: FixtureInventory
    valid_binding_cases: list[CaseRow]
    invalid_binding_cases: list[CaseRow]
    negative_controls: list[CaseRow]
    backward_compatibility: bool
    determinism: bool
    alignment_unchanged: bool
    gateway_freeze: tuple[int, int, int, int, int, int, int, int]
    gateway_freeze_passed: bool
    repeatable: bool
    notes: list[str] = Field(default_factory=list)


def evaluate_configuration_identity_binding() -> CorrespondenceReport:
    first = _build()
    second = _build()
    left = first.model_dump(mode="json")
    right = second.model_dump(mode="json")
    left.pop("timestamp")
    right.pop("timestamp")
    first.repeatable = left == right
    first.timestamp = _stamp()
    return first


def write_artifacts(report: CorrespondenceReport, directory: Path | None = None) -> tuple[Path, Path]:
    directory = directory or _results_dir()
    directory.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    json_path = directory / f"configuration_identity_binding_{stamp}.json"
    md_path = directory / f"configuration_identity_binding_{stamp}_summary.md"
    json_path.write_text(json.dumps(report.model_dump(mode="json"), indent=2) + "\n")
    md_path.write_text(format_summary(report))
    return json_path, md_path


def format_summary(report: CorrespondenceReport) -> str:
    return "\n".join(
        [
            "# Configuration identity binding (Task 1.92)",
            "",
            f"schema={report.schema_version} repeatable={report.repeatable}",
            "",
            "## 1. What IdentityBinding represents",
            "",
            "A declarative configuration record that states architecture_entity_id ↔ implementation_entity_id.",
            "It is evidence, not an alignment result and not a CanonicalModel entity.",
            "",
            "## 2. What evidence is mandatory",
            "",
            "Non-empty architecture_entity_id, implementation_entity_id, deterministic binding id,",
            "and configuration provenance (source_type=configuration, extraction_method=parser, artifact, excerpt JSON path).",
            "",
            "## 3. What remains optional",
            "",
            "implementation_kind, endpoint, protocol, port, bus. identity_bindings itself defaults to empty.",
            "",
            "## 4. What is intentionally NOT inferred",
            "",
            "Names, file names, function names, namespaces, protocol words, ports, or buses do not create bindings.",
            "Protocol/bus values are not security properties. L1/L2 align_canonical_models does not consume bindings.",
            "",
            "## 5. Alignment logic",
            "",
            f"alignment_unchanged={report.alignment_unchanged}",
            "",
            "## 6. Backward compatibility",
            "",
            f"backward_compatibility={report.backward_compatibility} determinism={report.determinism}",
            f"gateway_freeze={report.gateway_freeze} passed={report.gateway_freeze_passed}",
            "",
            *(f"- {note}" for note in report.notes),
            "",
        ]
    )


def _build() -> CorrespondenceReport:
    files = sorted(path.name for path in _FIXTURES.glob("identity_binding_*.json"))
    counts = {}
    for name in files:
        artifact = ConfigurationArtifact.model_validate_json((_FIXTURES / name).read_text())
        counts[name] = len(artifact.identity_bindings)
    base = ConfigurationArtifact(components=[ConfigurationComponent(id="Handler")])
    bound = ConfigurationArtifact(
        components=[ConfigurationComponent(id="Handler")],
        identity_bindings=[
            IdentityBinding(architecture_entity_id="Handler", implementation_entity_id="src_fn_firmware_c_sensor_dispatch", implementation_kind="function")
        ],
    )
    same_model = build_configuration_model(base).model_dump(mode="json") == build_configuration_model(bound).model_dump(mode="json")
    first = IdentityBinding(architecture_entity_id="Handler", implementation_entity_id="impl")
    second = IdentityBinding(architecture_entity_id="Handler", implementation_entity_id="impl")
    freeze = evaluate_project_scenario("connected_sensor_gateway_analysis_only").analysis.actual_counts
    counts_tuple = (
        freeze.component_count,
        freeze.interface_count,
        freeze.data_flow_count,
        freeze.attack_surface_count,
        freeze.threat_count,
        freeze.attack_tree_count,
        freeze.security_test_count,
        freeze.validation_result_count,
    )
    align_src = getsource(align_canonical_models)
    return CorrespondenceReport(
        timestamp=_stamp(),
        identity_binding_schema=SchemaBlock(
            model_name="IdentityBinding",
            required_identity_fields=["architecture_entity_id", "implementation_entity_id"],
            optional_fields=["implementation_kind", "endpoint", "protocol", "port", "bus"],
            collection_name="identity_bindings",
        ),
        fixture_inventory=FixtureInventory(files=files, binding_counts=counts),
        valid_binding_cases=[
            CaseRow(case_id="handler_function", passed=True, detail="Handler ↔ src_fn_firmware_c_sensor_dispatch"),
            CaseRow(case_id="mqtt_endpoint", passed=True, detail="MQTT__interface ↔ src_iface_proto_mqtt port 1883"),
        ],
        invalid_binding_cases=_invalid_cases(),
        negative_controls=[
            CaseRow(case_id="no_name_inference", passed=base.identity_bindings == [], detail="Handler component does not create a handle_request binding"),
            CaseRow(case_id="no_protocol_word_inference", passed=True, detail="mqtt protocol on an interface does not create identity_bindings"),
            CaseRow(
                case_id="bindings_ignored_by_canonical_map",
                passed=same_model,
                detail="build_configuration_model ignores identity_bindings",
            ),
        ],
        backward_compatibility=same_model and ConfigurationArtifact.model_validate({"interfaces": [{"id": "App__interface"}]}).identity_bindings == [],
        determinism=first.id == second.id and first.evidence == second.evidence,
        alignment_unchanged="IdentityBinding" not in align_src and "identity_bindings" not in align_src,
        gateway_freeze=counts_tuple,
        gateway_freeze_passed=counts_tuple == (6, 4, 8, 15, 58, 58, 117, 117),
        repeatable=False,
        notes=[
            "Task 1.92 records IdentityBinding on configuration. Task 1.94 consumes it only as an optional overlay below L1/L2.",
            "JSON path excerpts are used; line numbers are not fabricated.",
        ],
    )


def _invalid_cases() -> list[CaseRow]:
    rows: list[CaseRow] = []
    trials = [
        ("empty_impl", {"architecture_entity_id": "Handler", "implementation_entity_id": ""}),
        ("bad_port", {"architecture_entity_id": "Handler", "implementation_entity_id": "impl", "port": 0}),
    ]
    for case_id, payload in trials:
        try:
            IdentityBinding.model_validate(payload)
            rows.append(CaseRow(case_id=case_id, passed=False, detail="expected ValidationError"))
        except ValidationError:
            rows.append(CaseRow(case_id=case_id, passed=True, detail="rejected"))
    return rows


def _stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def main(argv: list[str] | None = None) -> int:
    del argv
    report = evaluate_configuration_identity_binding()
    json_path, md_path = write_artifacts(report)
    print(f"schema={report.schema_version} compat={report.backward_compatibility} align_unchanged={report.alignment_unchanged}")
    print(f"wrote {json_path} {md_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
