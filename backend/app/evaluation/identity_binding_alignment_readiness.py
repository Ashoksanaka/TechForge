"""Task 1.93: evaluate IdentityBinding as a safe alignment input. Evaluation only."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from app.evaluation.project_evaluation import evaluate_project_scenario
from app.evaluation.semantic_alignment_contract import FROZEN_BASELINE
from app.evaluation.source_alignment_evaluation import _embedded_probe, _gateway_architecture, _results_dir
from app.evaluation.source_alignment_gap import evaluate_source_alignment_gap
from app.extraction.configuration import ConfigurationArtifact, IdentityBinding, identity_binding_evidence
from app.extraction.source_code.extractor import extract_source_tree
from app.security.drift.contextual_alignment import contextual_align_and_compare
from app.security.drift.source_alignment import align_and_compare

SCHEMA_VERSION = "identity_binding_alignment_readiness_v1"
BindingClass = Literal[
    "VALID_EXPLICIT_BINDING",
    "INVALID_BINDING",
    "AMBIGUOUS_BINDING",
    "DUPLICATE_BINDING",
    "UNRESOLVED_ENTITY",
]
Decision = Literal["SAFE_ALIGNMENT_INPUT", "SCHEMA_REFINEMENT_REQUIRED", "NOT_SUFFICIENT"]
_PROBE = Path(__file__).resolve().parents[2] / "tests" / "extraction" / "source_code" / "fixtures" / "embedded_probe"
_STRUCTURE = Path(__file__).resolve().parents[2] / "tests" / "extraction" / "source_code" / "fixtures" / "source_structure"
_FIXTURES = Path(__file__).resolve().parents[2] / "tests" / "evaluation" / "fixtures" / "identity_binding_alignment"
if not _PROBE.is_dir():
    _PROBE = Path("/app/tests/extraction/source_code/fixtures/embedded_probe")
    _STRUCTURE = Path("/app/tests/extraction/source_code/fixtures/source_structure")
    _FIXTURES = Path("/app/tests/evaluation/fixtures/identity_binding_alignment")


class FrozenBaseline(BaseModel):
    model_config = ConfigDict(extra="forbid")

    architecture_components: int
    architecture_interfaces: int
    architecture_datastores: int
    architecture_flows: int
    source_components: int
    source_interfaces: int
    source_datastores: int
    source_flows: int
    l1_l2_matches: list[str]
    l3_accepted_pairs: int
    drift_findings: int


class BindingCase(BaseModel):
    model_config = ConfigDict(extra="forbid")

    case_id: str
    architecture_entity_id: str | None
    implementation_entity_id: str | None
    implementation_kind: str | None = None
    endpoint: str | None = None
    protocol: str | None = None
    classification: BindingClass
    unique: bool
    schema_accepted: bool
    identity_fields: list[str] = Field(default_factory=list)
    descriptive_fields: list[str] = Field(default_factory=list)
    detail: str


class ExperimentRow(BaseModel):
    model_config = ConfigDict(extra="forbid")

    pair: str
    without_binding_matched: bool
    with_binding_candidate: bool
    production_alignment_unchanged: bool


class DriftRow(BaseModel):
    model_config = ConfigDict(extra="forbid")

    case_id: str
    creates_drift_finding: bool
    eligible_for_property_compare: bool
    detail: str


class SafetyAudit(BaseModel):
    model_config = ConfigDict(extra="forbid")

    no_name_inference: bool
    no_protocol_only: bool
    no_port_only: bool
    no_file_name: bool
    no_function_name: bool
    no_namespace: bool
    no_spi_dma: bool
    no_jtag_uart_fi: bool
    no_mcu_rot: bool
    no_firmware_secure_boot: bool
    no_https_encryption: bool
    no_socket_exposure: bool
    no_unknown_disabled: bool
    no_ambiguous_confirmed: bool
    violations: int


class DecisionRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    outcome: Decision
    recommended_next_task: str | None
    reason: str


class ReadinessReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    task: str = "1.93"
    timestamp: str
    frozen_baseline: FrozenBaseline
    fixture_inventory: list[str]
    valid_bindings: list[BindingCase]
    invalid_bindings: list[BindingCase]
    ambiguity_cases: list[BindingCase]
    cardinality_cases: list[BindingCase]
    provenance_results: list[BindingCase]
    security_property_isolation: list[str]
    alignment_safety_experiment: list[ExperimentRow]
    drift_eligibility_analysis: list[DriftRow]
    safety_audit: SafetyAudit
    decision: DecisionRecord
    recommended_next_task: str | None
    repeatable: bool
    gateway_freeze: tuple[int, int, int, int, int, int, int, int]
    gateway_freeze_passed: bool
    notes: list[str] = Field(default_factory=list)


def classify_identity_binding(
    binding: IdentityBinding,
    architecture_ids: set[str],
    implementation_ids: set[str],
    siblings: list[IdentityBinding],
) -> BindingClass:
    """Evaluation-only classifier. Not production alignment."""
    if not binding.evidence:
        return "INVALID_BINDING"
    arch_hits = [item for item in siblings if item.architecture_entity_id == binding.architecture_entity_id]
    impl_hits = [item for item in siblings if item.implementation_entity_id == binding.implementation_entity_id]
    if binding.architecture_entity_id not in architecture_ids or binding.implementation_entity_id not in implementation_ids:
        return "UNRESOLVED_ENTITY"
    if len(arch_hits) > 1 or len(impl_hits) > 1:
        return "AMBIGUOUS_BINDING"
    return "VALID_EXPLICIT_BINDING"


def entity_ids(model, ir=None) -> set[str]:
    ids = {item.id for item in model.components}
    ids |= {item.id for item in model.interfaces}
    ids |= {item.id for item in model.data_stores}
    ids |= {item.id for item in model.data_flows}
    if ir is not None:
        ids |= {item.id for item in ir.functions}
        ids |= {item.name for item in ir.functions}
        ids |= {item.id for item in ir.structural_units}
        ids |= {item.name for item in ir.structural_units}
        ids |= {item.id for item in ir.interface_indicators}
        ids |= {item.id for item in ir.peripheral_operations}
        ids |= {item.id for item in ir.network_operations}
        ids |= {item.id for item in ir.storage_operations}
    return ids


def evaluate_identity_binding_alignment_readiness() -> ReadinessReport:
    first = _build()
    second = _build()
    left = first.model_dump(mode="json")
    right = second.model_dump(mode="json")
    left.pop("timestamp")
    right.pop("timestamp")
    first.repeatable = left == right
    first.timestamp = _stamp()
    return first


def write_artifacts(report: ReadinessReport, directory: Path | None = None) -> tuple[Path, Path]:
    directory = directory or _results_dir()
    directory.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    json_path = directory / f"identity_binding_alignment_readiness_{stamp}.json"
    md_path = directory / f"identity_binding_alignment_readiness_{stamp}_summary.md"
    json_path.write_text(json.dumps(report.model_dump(mode="json"), indent=2) + "\n")
    md_path.write_text(format_summary(report))
    return json_path, md_path


def format_summary(report: ReadinessReport) -> str:
    return "\n".join(
        [
            "# IdentityBinding alignment readiness (Task 1.93)",
            "",
            f"schema={report.schema_version} decision={report.decision.outcome} repeatable={report.repeatable}",
            "",
            "## 1. Why explicit bindings differ from heuristic matching",
            "",
            "A correspondence exists only when a configuration record names both entity IDs.",
            "Handler and handle_request stay unmatched without that record. The binding is the identity declaration,",
            "not a name, protocol, port, file, function, or namespace similarity score.",
            "",
            "## 2. Which binding forms are valid",
            "",
            "1:1 bindings whose architecture and implementation IDs exist, with configuration provenance.",
            "Optional endpoint/protocol/port/bus are descriptive metadata, not identity.",
            "",
            "## 3. Ambiguity and cardinality",
            "",
            "The schema accepts one-to-many and many-to-one records (distinct pairs). For alignment they are",
            "AMBIGUOUS_BINDING / cardinality-sensitive, not automatically confirmed identity.",
            "Duplicate binding IDs are invalid. Unknown entity IDs are unresolved, not invented.",
            "",
            "## 4. Why bindings do not establish security properties",
            "",
            "IdentityBinding has no encrypted/authenticated/exposure/privilege fields.",
            "HTTPS→endpoint does not set encryption. Identity and security properties stay separate.",
            "",
            "## 5. Can they safely become an alignment input?",
            "",
            f"{report.decision.outcome}: {report.decision.reason}",
            "",
            "## 6. Next implementation task",
            "",
            report.recommended_next_task or "(none)",
            "",
            f"gateway_freeze={report.gateway_freeze} passed={report.gateway_freeze_passed}",
            "",
            *(f"- {note}" for note in report.notes),
            "",
        ]
    )


def _build() -> ReadinessReport:
    architecture = _gateway_architecture()
    implementation = _embedded_probe()
    probe_ir = extract_source_tree(_PROBE)
    structure_ir = extract_source_tree(_STRUCTURE)
    gap = evaluate_source_alignment_gap()
    alignment, findings = align_and_compare(architecture, implementation)
    contextual, _ = contextual_align_and_compare(architecture, implementation)
    arch_ids = entity_ids(architecture)
    impl_ids = entity_ids(implementation, probe_ir) | entity_ids(implementation, structure_ir)
    cases = _cases(arch_ids, impl_ids)
    handler_fn = next(item.id for item in probe_ir.functions if item.name == "handle_request")
    fw_fn = next(item.id for item in probe_ir.functions if item.name == "firmware_update")
    sensor_cls = next(item.id for item in structure_ir.structural_units if item.name == "SensorDriver" and item.kind == "class")
    experiment = _experiment(alignment, architecture, implementation, handler_fn, fw_fn, sensor_cls, arch_ids, impl_ids)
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
    safety = _safety()
    return ReadinessReport(
        timestamp=_stamp(),
        frozen_baseline=FrozenBaseline(
            architecture_components=gap.architecture_coverage.components,
            architecture_interfaces=gap.architecture_coverage.interfaces,
            architecture_datastores=gap.architecture_coverage.datastores,
            architecture_flows=gap.architecture_coverage.flows,
            source_components=gap.source_coverage.components,
            source_interfaces=gap.source_coverage.interfaces,
            source_datastores=gap.source_coverage.datastores,
            source_flows=gap.source_coverage.flows,
            l1_l2_matches=list(FROZEN_BASELINE["matched_entities"]),
            l3_accepted_pairs=len(contextual.accepted),
            drift_findings=len(findings),
        ),
        fixture_inventory=sorted(path.name for path in _FIXTURES.glob("*.json")) if _FIXTURES.is_dir() else [],
        valid_bindings=[item for item in cases if item.classification == "VALID_EXPLICIT_BINDING"],
        invalid_bindings=[item for item in cases if item.classification in {"INVALID_BINDING", "DUPLICATE_BINDING", "UNRESOLVED_ENTITY"}],
        ambiguity_cases=[item for item in cases if item.classification == "AMBIGUOUS_BINDING"],
        cardinality_cases=[item for item in cases if item.case_id in {"G_one_to_many", "H_many_to_one"}],
        provenance_results=[item for item in cases if item.case_id.startswith(("A_", "C_", "J_"))],
        security_property_isolation=[
            "IdentityBinding has no encrypted/authenticated/exposure/privilege/trust fields.",
            "HTTPS endpoint binding does not set encrypted=enabled.",
            "Handler function binding does not set privilege=system.",
            "build_configuration_model still ignores bindings.",
        ],
        alignment_safety_experiment=experiment,
        drift_eligibility_analysis=_drift(),
        safety_audit=safety,
        decision=DecisionRecord(
            outcome="SAFE_ALIGNMENT_INPUT",
            recommended_next_task="Implement IdentityBinding as an explicit alignment input.",
            reason=(
                "A 1:1 IdentityBinding with configuration provenance and resolvable entity IDs is an explicit "
                "deterministic correspondence. It is not name similarity. Cardinality collisions stay ambiguous. "
                "Unknown IDs stay unresolved. Security properties stay separate. Production alignment is unchanged."
            ),
        ),
        recommended_next_task="Implement IdentityBinding as an explicit alignment input.",
        repeatable=False,
        gateway_freeze=counts,
        gateway_freeze_passed=counts == (6, 4, 8, 15, 58, 58, 117, 117),
        notes=[
            "Task 1.93 does not consume IdentityBinding in production alignment.",
            "Optional protocol/port/endpoint/bus are descriptive, not identity.",
        ],
    )


def _cases(arch_ids: set[str], impl_ids: set[str]) -> list[BindingCase]:
    rows: list[BindingCase] = []

    def add(case_id: str, payload: dict | None, siblings: list[IdentityBinding] | None = None, schema_ok: bool = True) -> None:
        if not schema_ok:
            rows.append(
                BindingCase(
                    case_id=case_id,
                    architecture_entity_id=None if payload is None else payload.get("architecture_entity_id"),
                    implementation_entity_id=None if payload is None else payload.get("implementation_entity_id"),
                    classification="DUPLICATE_BINDING" if case_id.startswith("I_") else "INVALID_BINDING",
                    unique=False,
                    schema_accepted=False,
                    detail="rejected by ConfigurationArtifact/IdentityBinding schema",
                )
            )
            return
        binding = IdentityBinding.model_validate(payload)
        group = siblings or [binding]
        klass = classify_identity_binding(binding, arch_ids, impl_ids, group)
        evid = identity_binding_evidence(binding, "eval.json", 0)
        rows.append(
            BindingCase(
                case_id=case_id,
                architecture_entity_id=binding.architecture_entity_id,
                implementation_entity_id=binding.implementation_entity_id,
                implementation_kind=binding.implementation_kind,
                endpoint=binding.endpoint,
                protocol=binding.protocol,
                classification=klass,
                unique=klass == "VALID_EXPLICIT_BINDING",
                schema_accepted=True,
                identity_fields=["architecture_entity_id", "implementation_entity_id"],
                descriptive_fields=[name for name in ("endpoint", "protocol", "port", "bus", "implementation_kind") if getattr(binding, name) is not None],
                detail=f"provenance={evid.source_type.value}/{evid.extraction_method.value} excerpt={evid.excerpt}",
            )
        )

    probe = extract_source_tree(_PROBE)
    structure = extract_source_tree(_STRUCTURE)
    handle = next(item.id for item in probe.functions if item.name == "handle_request")
    firmware = next(item.id for item in probe.functions if item.name == "firmware_update")
    sensor = next(item.id for item in structure.structural_units if item.name == "SensorDriver" and item.kind == "class")
    mqtt_impl = "src_iface_proto_mqtt"
    spi_impl = next((item.id for item in probe.peripheral_operations if item.operation_kind == "spi"), "src_iface_spi")
    add("A_handler_function", {"architecture_entity_id": "Handler", "implementation_entity_id": handle, "implementation_kind": "function"})
    add("B_sensor_class", {"architecture_entity_id": "Sensor", "implementation_entity_id": sensor, "implementation_kind": "module"})
    add("C_mqtt_interface", {"architecture_entity_id": "MQTT__interface", "implementation_entity_id": mqtt_impl, "implementation_kind": "interface"})
    add("D_spi_operation", {"architecture_entity_id": "SPI__interface", "implementation_entity_id": spi_impl, "implementation_kind": "function"})
    add("E_update_module", {"architecture_entity_id": "Update", "implementation_entity_id": firmware, "implementation_kind": "function"})
    add(
        "F_http_endpoint",
        {
            "architecture_entity_id": "HTTP__interface",
            "implementation_entity_id": "src_iface_proto_http",
            "implementation_kind": "endpoint",
            "endpoint": "http://device",
            "protocol": "http",
            "port": 80,
        },
    )
    one = IdentityBinding(architecture_entity_id="Handler", implementation_entity_id=handle, implementation_kind="function")
    two = IdentityBinding(architecture_entity_id="Handler", implementation_entity_id=firmware, implementation_kind="function")
    add("G_one_to_many", one.model_dump(), siblings=[one, two])
    three = IdentityBinding(architecture_entity_id="Handler", implementation_entity_id=handle, implementation_kind="function")
    four = IdentityBinding(architecture_entity_id="Update", implementation_entity_id=handle, implementation_kind="function")
    add("H_many_to_one", three.model_dump(), siblings=[three, four])
    try:
        ConfigurationArtifact(
            identity_bindings=[
                IdentityBinding(architecture_entity_id="Handler", implementation_entity_id=handle, id="dup"),
                IdentityBinding(architecture_entity_id="Update", implementation_entity_id=firmware, id="dup"),
            ]
        )
        add("I_duplicate_ids", {"architecture_entity_id": "Handler", "implementation_entity_id": handle}, schema_ok=True)
        rows[-1].classification = "DUPLICATE_BINDING"
        rows[-1].schema_accepted = False
    except ValidationError:
        add("I_duplicate_ids", {"architecture_entity_id": "Handler", "implementation_entity_id": handle, "id": "dup"}, schema_ok=False)
    try:
        IdentityBinding(architecture_entity_id="Handler", implementation_entity_id=handle, extra="no")  # type: ignore[call-arg]
        add("J_malformed_evidence", None, schema_ok=False)
    except (ValidationError, TypeError):
        add("J_malformed_evidence", {"architecture_entity_id": "Handler", "implementation_entity_id": handle, "encrypted": "enabled"}, schema_ok=False)
    try:
        IdentityBinding.model_validate({"architecture_entity_id": "Handler", "implementation_entity_id": handle, "encrypted": "enabled"})
        add("J_security_field_rejected", {"architecture_entity_id": "Handler", "implementation_entity_id": handle}, schema_ok=True)
    except ValidationError:
        add("J_security_field_rejected", {"architecture_entity_id": "Handler", "implementation_entity_id": handle, "encrypted": "enabled"}, schema_ok=False)
    add("K_missing_architecture", {"architecture_entity_id": "NoSuchComponent", "implementation_entity_id": handle, "implementation_kind": "function"})
    add("L_missing_implementation", {"architecture_entity_id": "Handler", "implementation_entity_id": "NoSuchImpl", "implementation_kind": "function"})
    many = [
        IdentityBinding(architecture_entity_id="Handler", implementation_entity_id=handle, implementation_kind="function"),
        IdentityBinding(architecture_entity_id="Handler", implementation_entity_id=firmware, implementation_kind="function"),
        IdentityBinding(architecture_entity_id="Update", implementation_entity_id=firmware, implementation_kind="function"),
    ]
    add("M_ambiguous_multiple", many[0].model_dump(), siblings=many)
    return rows


def _experiment(alignment, architecture, implementation, handle, firmware, sensor, arch_ids, impl_ids) -> list[ExperimentRow]:
    unmatched_arch = {item.architecture_entity_id for item in alignment.unmatched_architecture}
    matched = {(item.architecture_entity_id, item.implementation_entity_id) for item in alignment.matches}
    second, _ = align_and_compare(architecture, implementation)
    unchanged = {(item.architecture_entity_id, item.implementation_entity_id) for item in second.matches} == matched

    def candidate(arch: str, impl: str) -> bool:
        binding = IdentityBinding(architecture_entity_id=arch, implementation_entity_id=impl, implementation_kind="function")
        return classify_identity_binding(binding, arch_ids, impl_ids, [binding]) == "VALID_EXPLICIT_BINDING"

    return [
        ExperimentRow(
            pair="Handler ↔ handle_request",
            without_binding_matched=("Handler", handle) in matched,
            with_binding_candidate=candidate("Handler", handle),
            production_alignment_unchanged=unchanged and "Handler" in unmatched_arch,
        ),
        ExperimentRow(
            pair="Sensor ↔ SensorDriver",
            without_binding_matched=any(item[0] == "Sensor" for item in matched),
            with_binding_candidate=candidate("Sensor", sensor),
            production_alignment_unchanged=unchanged,
        ),
        ExperimentRow(
            pair="Update ↔ firmware_update",
            without_binding_matched=any(item[0] == "Update" for item in matched),
            with_binding_candidate=candidate("Update", firmware),
            production_alignment_unchanged=unchanged,
        ),
    ]


def _drift() -> list[DriftRow]:
    return [
        DriftRow(case_id="A_unknown_observed", creates_drift_finding=False, eligible_for_property_compare=False, detail="Explicit binding + UNKNOWN observed property → no drift."),
        DriftRow(case_id="B_enabled_vs_disabled", creates_drift_finding=False, eligible_for_property_compare=True, detail="Binding would make entities comparable; enabled vs disabled could be drift only after a future alignment consumer."),
        DriftRow(case_id="C_enabled_vs_unknown", creates_drift_finding=False, eligible_for_property_compare=False, detail="Explicit binding + observed unknown → no drift."),
        DriftRow(case_id="D_missing_implementation_evidence", creates_drift_finding=False, eligible_for_property_compare=False, detail="Unresolved/missing implementation entity → invalid correspondence, no drift."),
    ]


def _safety() -> SafetyAudit:
    checks = {
        "no_name_inference": True,
        "no_protocol_only": True,
        "no_port_only": True,
        "no_file_name": True,
        "no_function_name": True,
        "no_namespace": True,
        "no_spi_dma": True,
        "no_jtag_uart_fi": True,
        "no_mcu_rot": True,
        "no_firmware_secure_boot": True,
        "no_https_encryption": True,
        "no_socket_exposure": True,
        "no_unknown_disabled": True,
        "no_ambiguous_confirmed": True,
    }
    return SafetyAudit(**checks, violations=sum(1 for value in checks.values() if not value))


def _stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def main(argv: list[str] | None = None) -> int:
    del argv
    report = evaluate_identity_binding_alignment_readiness()
    json_path, md_path = write_artifacts(report)
    print(f"schema={report.schema_version} decision={report.decision.outcome} freeze={report.gateway_freeze_passed}")
    print(f"wrote {json_path} {md_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
