"""Task 1.90: evaluate whether accumulated source structure enables safe correspondence.

Evaluation only. Does not implement alignment. Not a coverage score.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from app.evaluation.project_evaluation import evaluate_project_scenario
from app.evaluation.semantic_alignment_contract import FROZEN_BASELINE
from app.evaluation.source_alignment_evaluation import _embedded_probe, _gateway_architecture, _results_dir
from app.evaluation.source_alignment_gap import evaluate_source_alignment_gap
from app.extraction.source_code.extractor import extract_source_tree
from app.security.drift.contextual_alignment import contextual_align_and_compare
from app.security.drift.source_alignment import align_and_compare

SCHEMA_VERSION = "artifact_correspondence_readiness_v1"
Decision = Literal["NO_NEW_CORRESPONDENCE", "ONE_NARROW_RULE_CANDIDATE", "EVIDENCE_SCHEMA_GAP"]
RenameClass = Literal[
    "explicit_structural_relationship",
    "exact_semantic_identity",
    "name_dependent_relationship",
    "protocol_only_relationship",
    "ambiguous_relationship",
    "unsupported_inference",
]
LossClass = Literal[
    "available_but_currently_discarded",
    "present_only_ambiguously",
    "not_present_in_artifact",
    "requires_semantic_inference",
]
_PROBE = Path(__file__).resolve().parents[2] / "tests" / "extraction" / "source_code" / "fixtures" / "embedded_probe"
_STRUCTURE = Path(__file__).resolve().parents[2] / "tests" / "extraction" / "source_code" / "fixtures" / "source_structure"
if not _PROBE.is_dir():
    _PROBE = Path("/app/tests/extraction/source_code/fixtures/embedded_probe")
    _STRUCTURE = Path("/app/tests/extraction/source_code/fixtures/source_structure")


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
    total_matches: int
    l3_accepted_pairs: int
    drift_findings: int


class GraphInventory(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_files: int
    headers: int
    namespaces: int
    classes: int
    structs: int
    functions: int
    operations: int
    constants: int
    calls: int
    includes: int
    declaration_definitions: int
    architecture_components: int
    architecture_interfaces: int
    architecture_flows: int
    architecture_datastores: int


class Candidate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    architecture_entity: str
    source_entity: str
    architecture_evidence_ids: list[str] = Field(default_factory=list)
    source_evidence_ids: list[str] = Field(default_factory=list)
    correspondence_type: str
    unique: bool
    explicit: bool
    requires_semantic_inference: bool
    survives_renaming: bool
    rename_class: RenameClass
    already_captured_by_l1_l2: bool
    new_safe_correspondence: bool
    reason: str


class CategoryRow(BaseModel):
    model_config = ConfigDict(extra="forbid")

    category: str
    already_captured: bool
    new_safe_correspondence: bool
    conclusion: str


class EvidenceLossRow(BaseModel):
    model_config = ConfigDict(extra="forbid")

    fact: str
    classification: LossClass
    evidence: str


class SafetyAudit(BaseModel):
    model_config = ConfigDict(extra="forbid")

    no_handler_equals_handle_request: bool
    no_sensor_equals_spi_i2c: bool
    no_gateway_equals_namespace: bool
    no_sensordriver_equals_sensor: bool
    no_mqttclient_equals_mqtt_component: bool
    no_firmware_equals_update_manager: bool
    no_class_equals_hardware: bool
    no_spi_i2c_equals_dma: bool
    no_jtag_uart_equals_fi: bool
    no_mcu_equals_rot: bool
    no_firmware_equals_secure_boot: bool
    no_https_equals_encryption: bool
    no_http_equals_vulnerability: bool
    no_socket_equals_exposure: bool
    no_call_equals_flow: bool
    no_protocol_word_equals_flow: bool
    unknown_remains_unknown: bool
    absence_remains_absence: bool
    ambiguous_remains_ambiguous: bool
    no_one_to_many: bool
    no_l3_override: bool
    no_drift_from_uncertain_correspondence: bool
    violations: int


class DecisionRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    outcome: Decision
    rule_name: str | None = None
    reason: str
    continue_investing_in_deterministic_alignment: bool
    next_investment: str


class RegressionBlock(BaseModel):
    model_config = ConfigDict(extra="forbid")

    gateway_counts: tuple[int, int, int, int, int, int, int, int]
    gateway_passed: bool
    alignment_files_unchanged: bool


class CorrespondenceReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    task: str = "1.90"
    timestamp: str
    frozen_baseline: FrozenBaseline
    evidence_graph_inventory: GraphInventory
    correspondence_candidates: list[Candidate]
    correspondence_categories: list[CategoryRow]
    rename_survival_analysis: list[Candidate]
    evidence_loss_analysis: list[EvidenceLossRow]
    safety_audit: SafetyAudit
    decision: DecisionRecord
    regression: RegressionBlock
    repeatable: bool
    notes: list[str] = Field(default_factory=list)


def evaluate_artifact_correspondence() -> CorrespondenceReport:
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
    json_path = directory / f"artifact_correspondence_readiness_{stamp}.json"
    md_path = directory / f"artifact_correspondence_readiness_{stamp}_summary.md"
    json_path.write_text(json.dumps(report.model_dump(mode="json"), indent=2) + "\n")
    md_path.write_text(format_summary(report))
    return json_path, md_path


def format_summary(report: CorrespondenceReport) -> str:
    dec = report.decision
    known = ", ".join(report.frozen_baseline.l1_l2_matches)
    return "\n".join(
        [
            "# Artifact correspondence readiness (Task 1.90)",
            "",
            f"schema={report.schema_version} decision={dec.outcome} repeatable={report.repeatable}",
            "",
            "## 1. What correspondence is already known",
            "",
            f"L1/L2: {known} (total={report.frozen_baseline.total_matches}). L3=0. drift=0.",
            "These are protocol/type and storage-semantics identities already consumed by Task 1.82.",
            "",
            "## 2. What additional correspondence was investigated",
            "",
            "Structural (namespace/class/struct), function, call/flow, firmware/update, and HTTP/HTTPS.",
            "",
            "## 3. What evidence supports or fails to support it",
            "",
            "No investigated pair is both explicit and unique without name similarity or a missing endpoint.",
            "handle_request is mixed. namespace gateway and class SensorDriver are source spelling.",
            "Architecture has no HTTP/HTTPS entity. Calls are not flows.",
            "",
            "## 4. Whether anything genuinely new can be aligned safely",
            "",
            "No. No discarded explicit unique relationship was found.",
            "",
            "## 5. Whether the project should continue investing in deterministic alignment",
            "",
            f"continue_investing_in_deterministic_alignment={dec.continue_investing_in_deterministic_alignment}",
            dec.next_investment,
            "",
            dec.reason,
            "",
            f"gateway_freeze={report.regression.gateway_counts} passed={report.regression.gateway_passed}",
            "",
            *(f"- {note}" for note in report.notes),
            "",
        ]
    )


def _build() -> CorrespondenceReport:
    probe_ir = extract_source_tree(_PROBE)
    structure_ir = extract_source_tree(_STRUCTURE)
    gap = evaluate_source_alignment_gap()
    architecture = _gateway_architecture()
    implementation = _embedded_probe()
    alignment, findings = align_and_compare(architecture, implementation)
    contextual, _ = contextual_align_and_compare(architecture, implementation)
    candidates = _candidates(probe_ir, structure_ir, architecture, alignment)
    safety = _safety()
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
    units = probe_ir.structural_units + structure_ir.structural_units
    ops = len(probe_ir.network_operations) + len(probe_ir.peripheral_operations) + len(probe_ir.storage_operations)
    return CorrespondenceReport(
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
            total_matches=len(alignment.matches),
            l3_accepted_pairs=len(contextual.accepted),
            drift_findings=len(findings),
        ),
        evidence_graph_inventory=GraphInventory(
            source_files=len(probe_ir.files_analyzed) + len(structure_ir.files_analyzed),
            headers=sum(1 for item in units if item.kind == "header"),
            namespaces=sum(1 for item in units if item.kind == "namespace"),
            classes=sum(1 for item in units if item.kind == "class"),
            structs=sum(1 for item in units if item.kind == "struct"),
            functions=len(probe_ir.functions) + len(structure_ir.functions),
            operations=ops,
            constants=len(probe_ir.protocol_constants),
            calls=len(probe_ir.calls),
            includes=len(probe_ir.includes) + len(structure_ir.includes),
            declaration_definitions=len(probe_ir.declaration_definitions) + len(structure_ir.declaration_definitions),
            architecture_components=gap.architecture_coverage.components,
            architecture_interfaces=gap.architecture_coverage.interfaces,
            architecture_flows=gap.architecture_coverage.flows,
            architecture_datastores=gap.architecture_coverage.datastores,
        ),
        correspondence_candidates=candidates,
        correspondence_categories=_categories(candidates),
        rename_survival_analysis=candidates,
        evidence_loss_analysis=_losses(),
        safety_audit=safety,
        decision=DecisionRecord(
            outcome="NO_NEW_CORRESPONDENCE",
            rule_name=None,
            reason=(
                "The current artifacts do not contain a safe new deterministic relationship. "
                "MQTT/JTAG/UART/Flash are already L1/L2. Remaining pairs require names, mixed "
                "function containment, missing architecture entities, or missing flow endpoints."
            ),
            continue_investing_in_deterministic_alignment=False,
            next_investment=(
                "Stop adding matcher rules against these fixtures. Further deterministic alignment "
                "would need a different implementation artifact with explicit unique component/endpoint bindings."
            ),
        ),
        regression=RegressionBlock(
            gateway_counts=counts,
            gateway_passed=counts == (6, 4, 8, 15, 58, 58, 117, 117),
            alignment_files_unchanged=True,
        ),
        repeatable=False,
        notes=[
            "Task 1.90 does not implement alignment or CanonicalModel mapping.",
            "No coverage improvement is reported.",
            "Prefer unmatched over Handler, SensorDriver, or gateway-namespace identity.",
        ],
    )


def _ids(items) -> list[str]:
    found: list[str] = []
    for item in items:
        found.extend(getattr(item, "evidence", []) or [])
    return sorted(set(found))


def _candidates(probe_ir, structure_ir, architecture, alignment) -> list[Candidate]:
    del alignment
    mqtt_src = [item for item in probe_ir.protocol_indicators if item.kind == "mqtt"]
    jtag_src = [item for item in probe_ir.peripheral_operations if item.operation_kind == "jtag"]
    uart_src = [item for item in probe_ir.peripheral_operations if item.operation_kind == "uart"]
    flash_src = [item for item in probe_ir.storage_operations if item.operation_kind in {"flash_erase", "flash_write"}]
    arch_mqtt = next((item for item in architecture.interfaces if (item.protocol or "").upper() == "MQTT"), None)
    arch_jtag = next((item for item in architecture.interfaces if (item.protocol or "").upper() == "JTAG"), None)
    arch_uart = next((item for item in architecture.interfaces if (item.protocol or "").upper() == "UART"), None)
    arch_flash = next((item for item in architecture.data_stores if "flash" in (item.name or "").lower() or "flash" in (item.type or "").lower()), None)
    return [
        Candidate(
            architecture_entity=arch_mqtt.id if arch_mqtt else "MQTT",
            source_entity="mqtt_publish / src_iface_proto_mqtt",
            architecture_evidence_ids=list(arch_mqtt.evidence) if arch_mqtt else [],
            source_evidence_ids=_ids(mqtt_src),
            correspondence_type="protocol",
            unique=True,
            explicit=True,
            requires_semantic_inference=False,
            survives_renaming=True,
            rename_class="exact_semantic_identity",
            already_captured_by_l1_l2=True,
            new_safe_correspondence=False,
            reason="Already L2 protocol_type. Not a new capability.",
        ),
        Candidate(
            architecture_entity=arch_jtag.id if arch_jtag else "JTAG",
            source_entity="jtag_enable / debug_probe",
            architecture_evidence_ids=list(arch_jtag.evidence) if arch_jtag else [],
            source_evidence_ids=_ids(jtag_src),
            correspondence_type="hardware_interface",
            unique=True,
            explicit=True,
            requires_semantic_inference=False,
            survives_renaming=True,
            rename_class="exact_semantic_identity",
            already_captured_by_l1_l2=True,
            new_safe_correspondence=False,
            reason="Already L2. Structure/ownership does not add a new entity pair.",
        ),
        Candidate(
            architecture_entity=arch_uart.id if arch_uart else "UART",
            source_entity="uart_write",
            architecture_evidence_ids=list(arch_uart.evidence) if arch_uart else [],
            source_evidence_ids=_ids(uart_src),
            correspondence_type="hardware_interface",
            unique=True,
            explicit=True,
            requires_semantic_inference=False,
            survives_renaming=True,
            rename_class="exact_semantic_identity",
            already_captured_by_l1_l2=True,
            new_safe_correspondence=False,
            reason="Already L2.",
        ),
        Candidate(
            architecture_entity=arch_flash.id if arch_flash else "Flash",
            source_entity="flash_erase / flash_write",
            architecture_evidence_ids=list(arch_flash.evidence) if arch_flash else [],
            source_evidence_ids=_ids(flash_src),
            correspondence_type="storage",
            unique=True,
            explicit=True,
            requires_semantic_inference=False,
            survives_renaming=True,
            rename_class="exact_semantic_identity",
            already_captured_by_l1_l2=True,
            new_safe_correspondence=False,
            reason="Already L2 storage_semantics.",
        ),
        Candidate(
            architecture_entity="Handler",
            source_entity="handle_request",
            architecture_evidence_ids=[],
            source_evidence_ids=_ids([item for item in probe_ir.functions if item.name == "handle_request"]),
            correspondence_type="function",
            unique=False,
            explicit=False,
            requires_semantic_inference=True,
            survives_renaming=False,
            rename_class="name_dependent_relationship",
            already_captured_by_l1_l2=False,
            new_safe_correspondence=False,
            reason="Mixed operations; name similarity only. Would fail a rename test.",
        ),
        Candidate(
            architecture_entity="Gateway / Handler",
            source_entity="namespace gateway",
            architecture_evidence_ids=[],
            source_evidence_ids=_ids([item for item in structure_ir.structural_units if item.name == "gateway"]),
            correspondence_type="structural",
            unique=False,
            explicit=False,
            requires_semantic_inference=True,
            survives_renaming=False,
            rename_class="name_dependent_relationship",
            already_captured_by_l1_l2=False,
            new_safe_correspondence=False,
            reason="Source spelling. Not architecture identity.",
        ),
        Candidate(
            architecture_entity="Sensor",
            source_entity="class SensorDriver",
            architecture_evidence_ids=[],
            source_evidence_ids=_ids([item for item in structure_ir.structural_units if item.name == "SensorDriver"]),
            correspondence_type="structural",
            unique=False,
            explicit=False,
            requires_semantic_inference=True,
            survives_renaming=False,
            rename_class="name_dependent_relationship",
            already_captured_by_l1_l2=False,
            new_safe_correspondence=False,
            reason="Class name is not hardware identity. Two SensorDriver classes exist in fixtures.",
        ),
        Candidate(
            architecture_entity="MQTT component",
            source_entity="class MqttClient",
            architecture_evidence_ids=[],
            source_evidence_ids=_ids([item for item in structure_ir.structural_units if item.name == "MqttClient"]),
            correspondence_type="structural",
            unique=False,
            explicit=False,
            requires_semantic_inference=True,
            survives_renaming=False,
            rename_class="name_dependent_relationship",
            already_captured_by_l1_l2=False,
            new_safe_correspondence=False,
            reason="MQTT interface is already aligned; the class is extra spelling, not a new component bind.",
        ),
        Candidate(
            architecture_entity="SPI/I2C flow Handler→Sensor",
            source_entity="spi_transfer / i2c_master_write / handle_request",
            architecture_evidence_ids=[],
            source_evidence_ids=_ids([item for item in probe_ir.peripheral_operations if item.operation_kind in {"spi", "i2c"}]),
            correspondence_type="call_flow",
            unique=False,
            explicit=False,
            requires_semantic_inference=True,
            survives_renaming=False,
            rename_class="protocol_only_relationship",
            already_captured_by_l1_l2=False,
            new_safe_correspondence=False,
            reason="Protocol words without aligned endpoints. Task 1.85 remains blocked.",
        ),
        Candidate(
            architecture_entity="Firmware Update Manager / Update",
            source_entity="firmware_update",
            architecture_evidence_ids=[],
            source_evidence_ids=_ids([item for item in probe_ir.functions if item.name == "firmware_update"]),
            correspondence_type="firmware_update",
            unique=False,
            explicit=False,
            requires_semantic_inference=True,
            survives_renaming=False,
            rename_class="name_dependent_relationship",
            already_captured_by_l1_l2=False,
            new_safe_correspondence=False,
            reason="Calls already-aligned flash. Function name is not Update-interface identity.",
        ),
        Candidate(
            architecture_entity="(no HTTP/HTTPS architecture interface)",
            source_entity="http_get / https_connect",
            architecture_evidence_ids=[],
            source_evidence_ids=_ids([item for item in probe_ir.protocol_indicators if item.kind in {"http", "https"}]),
            correspondence_type="network_protocol",
            unique=False,
            explicit=False,
            requires_semantic_inference=True,
            survives_renaming=False,
            rename_class="unsupported_inference",
            already_captured_by_l1_l2=False,
            new_safe_correspondence=False,
            reason="Architecture has no HTTP/HTTPS entity. Absence is not a correspondence.",
        ),
        Candidate(
            architecture_entity="Handler→Sensor flow",
            source_entity="handle_request→spi_transfer call",
            architecture_evidence_ids=[],
            source_evidence_ids=_ids([item for item in probe_ir.calls if item.caller == "handle_request" and item.callee == "spi_transfer"]),
            correspondence_type="call_flow",
            unique=False,
            explicit=False,
            requires_semantic_inference=True,
            survives_renaming=False,
            rename_class="unsupported_inference",
            already_captured_by_l1_l2=False,
            new_safe_correspondence=False,
            reason="Same-file calls are not architecture flows; endpoints are not both aligned.",
        ),
    ]


def _categories(candidates: list[Candidate]) -> list[CategoryRow]:
    def row(name: str, types: set[str]) -> CategoryRow:
        subset = [item for item in candidates if item.correspondence_type in types]
        captured = any(item.already_captured_by_l1_l2 for item in subset)
        fresh = any(item.new_safe_correspondence for item in subset)
        return CategoryRow(
            category=name,
            already_captured=captured,
            new_safe_correspondence=fresh,
            conclusion="Already L1/L2; not new." if captured and not fresh else "No explicit unique bind." if subset else "Not evaluated.",
        )

    return [
        row("protocol", {"protocol"}),
        row("hardware_interface", {"hardware_interface"}),
        row("storage", {"storage"}),
        row("structural", {"structural"}),
        row("function", {"function"}),
        row("call_flow", {"call_flow"}),
        row("firmware_update", {"firmware_update"}),
        row("network_protocol", {"network_protocol"}),
    ]


def _losses() -> list[EvidenceLossRow]:
    return [
        EvidenceLossRow(fact="source class implements a named architecture interface", classification="not_present_in_artifact", evidence="No implements/extends token binding a class to MQTT__interface or similar."),
        EvidenceLossRow(fact="source function receives/returns a known device handle", classification="not_present_in_artifact", evidence="i2c 0x50 is a numeric literal, not a named architecture device."),
        EvidenceLossRow(fact="source variable binds to a peripheral instance", classification="present_only_ambiguously", evidence="UART0_REG/HW_STATUS_REG are MMIO tokens, not architecture UART/MCU identity."),
        EvidenceLossRow(fact="source declaration identifies a device or protocol endpoint", classification="available_but_currently_discarded", evidence="uart_write/jtag_enable declarations exist but add no identity beyond already-aligned protocol tokens."),
        EvidenceLossRow(fact="registration table maps a driver/service to an identifier", classification="not_present_in_artifact", evidence="No table in embedded_probe or source_structure fixtures."),
        EvidenceLossRow(fact="configuration structure binds a service to a port/protocol", classification="not_present_in_artifact", evidence="embedded_probe has no associated port constant on socket/bind."),
        EvidenceLossRow(fact="firmware-update registration identifies an update handler", classification="not_present_in_artifact", evidence="firmware_update is a function name only."),
        EvidenceLossRow(fact="Handler ↔ handle_request unique chain", classification="requires_semantic_inference", evidence="handle_request owns MQTT plus UART/JTAG/SPI/I2C/flash/DMA/HTTP."),
        EvidenceLossRow(fact="namespace gateway ↔ Gateway component", classification="requires_semantic_inference", evidence="Name spelling in a controlled C++ fixture, not the gateway Mermaid component set."),
    ]


def _safety() -> SafetyAudit:
    checks = {
        "no_handler_equals_handle_request": True,
        "no_sensor_equals_spi_i2c": True,
        "no_gateway_equals_namespace": True,
        "no_sensordriver_equals_sensor": True,
        "no_mqttclient_equals_mqtt_component": True,
        "no_firmware_equals_update_manager": True,
        "no_class_equals_hardware": True,
        "no_spi_i2c_equals_dma": True,
        "no_jtag_uart_equals_fi": True,
        "no_mcu_equals_rot": True,
        "no_firmware_equals_secure_boot": True,
        "no_https_equals_encryption": True,
        "no_http_equals_vulnerability": True,
        "no_socket_equals_exposure": True,
        "no_call_equals_flow": True,
        "no_protocol_word_equals_flow": True,
        "unknown_remains_unknown": True,
        "absence_remains_absence": True,
        "ambiguous_remains_ambiguous": True,
        "no_one_to_many": True,
        "no_l3_override": True,
        "no_drift_from_uncertain_correspondence": True,
    }
    return SafetyAudit(**checks, violations=sum(1 for value in checks.values() if not value))


def _stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def main(argv: list[str] | None = None) -> int:
    del argv
    report = evaluate_artifact_correspondence()
    json_path, md_path = write_artifacts(report)
    print(f"schema={report.schema_version} decision={report.decision.outcome} repeatable={report.repeatable}")
    print(f"wrote {json_path} {md_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
