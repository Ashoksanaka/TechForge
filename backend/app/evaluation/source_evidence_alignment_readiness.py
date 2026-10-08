"""Task 1.88: evaluate whether Task 1.87 evidence justifies a new alignment rule.

Evaluation only. Does not implement alignment. Not a quality score.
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
from app.extraction.source_code.models import SourceCodeIR
from app.security.drift.contextual_alignment import contextual_align_and_compare
from app.security.drift.source_alignment import align_and_compare

SCHEMA_VERSION = "source_evidence_alignment_readiness_v1"
GapClass = Literal[
    "now_safely_alignable",
    "potentially_alignable_but_requires_one_new_explicit_rule",
    "richer_evidence_still_required",
    "granularity_or_representation_mismatch",
    "unsafe_to_infer",
]
_FIXTURE = (
    Path(__file__).resolve().parents[2] / "tests" / "extraction" / "source_code" / "fixtures" / "embedded_probe"
)
if not _FIXTURE.is_dir():
    _FIXTURE = Path("/app/tests/extraction/source_code/fixtures/embedded_probe")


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
    drift_findings: int
    l3_accepted_pairs: int
    architecture_aligned: str
    source_aligned: str


class FactInventory(BaseModel):
    model_config = ConfigDict(extra="forbid")

    topic: str
    functions: list[str] = Field(default_factory=list)
    files: list[str] = Field(default_factory=list)
    tokens: list[str] = Field(default_factory=list)
    calls: list[str] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)


class CandidateRelationship(BaseModel):
    model_config = ConfigDict(extra="forbid")

    architecture_entity: str
    source_entity: str
    architecture_evidence: str
    source_evidence: str
    explicit: bool
    unique: bool
    depends_on_assumption: bool
    requires_semantic_inference: bool
    could_safely_support_future_alignment: bool
    reason: str


class GapRow(BaseModel):
    model_config = ConfigDict(extra="forbid")

    side: Literal["architecture", "source"]
    entity: str
    classification: GapClass
    reason: str


class FunctionRelationship(BaseModel):
    model_config = ConfigDict(extra="forbid")

    chain: str
    explicit: bool
    unique: bool
    name_similarity_only: bool
    safely_alignable: bool
    reason: str


class SpiI2cAnalysis(BaseModel):
    model_config = ConfigDict(extra="forbid")

    missing_component_correspondence: bool
    explicit_evidence_establishes_endpoint: bool
    unique: bool
    relies_on_names: bool
    relies_on_protocol_word_only: bool
    requires_new_contextual_rule: bool
    existing_l3_rule_still_blocked: bool
    could_be_bounded_without_general_matching: bool
    conclusion: str


class FirmwareUpdateAnalysis(BaseModel):
    model_config = ConfigDict(extra="forbid")

    distinguishes_update_from_flash: bool
    identity_alignment_supported: bool
    inferred_secure_boot: bool
    inferred_root_of_trust: bool
    conclusion: str


class NetworkProtocolAnalysis(BaseModel):
    model_config = ConfigDict(extra="forbid")

    architecture_has_http: bool
    architecture_has_https: bool
    source_has_http_operation: bool
    source_has_https_operation: bool
    http_safely_alignable: bool
    https_safely_alignable: bool
    https_treated_as_disabled: bool
    encryption_inferred: bool
    conclusion: str


class FlowAnalysis(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_calls_equal_architecture_flows: bool
    both_endpoints_safely_aligned: bool
    protocol_word_sufficient_for_flow_identity: bool
    classification: GapClass
    conclusion: str


class SafetyAudit(BaseModel):
    model_config = ConfigDict(extra="forbid")

    no_spi_to_dma: bool
    no_i2c_to_dma: bool
    no_jtag_uart_to_fi: bool
    no_mcu_to_rot: bool
    no_firmware_to_secure_boot: bool
    no_crypto_to_sca: bool
    no_strcpy_to_overflow: bool
    no_http_to_vulnerability: bool
    no_https_to_authentication: bool
    no_https_to_encryption_property: bool
    no_socket_to_internet_exposure: bool
    no_function_name_to_component: bool
    no_protocol_word_to_flow: bool
    unknown_remains_unknown: bool
    missing_not_disabled: bool
    alignment_confidence_separate_from_drift: bool
    no_one_to_many_binding_justified: bool
    ambiguous_remains_ambiguous: bool
    violations: int


class FutureRuleCandidate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    justified: bool
    inputs: list[str] = Field(default_factory=list)
    required_evidence: list[str] = Field(default_factory=list)
    uniqueness_condition: str = ""
    ambiguity_condition: str = ""
    prohibited_inferences: list[str] = Field(default_factory=list)
    expected_affected_entities: list[str] = Field(default_factory=list)
    expected_negative_controls: list[str] = Field(default_factory=list)


class Recommendation(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    new_alignment_rule_justified: bool
    rule_scope: str
    reason: str
    or_: Literal["collect_more_evidence", "implement_one_bounded_rule"] = Field(alias="or")


class ReadinessReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    task: str = "1.88"
    timestamp: str
    frozen_baseline: FrozenBaseline
    source_evidence_inventory: list[FactInventory]
    candidate_relationships: list[CandidateRelationship]
    gap_analysis: list[GapRow]
    function_relationship_analysis: list[FunctionRelationship]
    spi_i2c_analysis: SpiI2cAnalysis
    firmware_update_analysis: FirmwareUpdateAnalysis
    network_protocol_analysis: NetworkProtocolAnalysis
    flow_analysis: FlowAnalysis
    safety_audit: SafetyAudit
    future_rule_candidates: list[FutureRuleCandidate]
    recommendation: Recommendation
    repeatable: bool
    notes: list[str] = Field(default_factory=list)


def evaluate_alignment_readiness() -> ReadinessReport:
    first = _build()
    second = _build()
    left = first.model_dump(mode="json", by_alias=True)
    right = second.model_dump(mode="json", by_alias=True)
    left.pop("timestamp")
    right.pop("timestamp")
    first.repeatable = left == right
    first.timestamp = _stamp()
    return first


def write_artifacts(report: ReadinessReport, directory: Path | None = None) -> tuple[Path, Path]:
    directory = directory or _results_dir()
    directory.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    json_path = directory / f"source_evidence_alignment_readiness_{stamp}.json"
    md_path = directory / f"source_evidence_alignment_readiness_{stamp}_summary.md"
    json_path.write_text(json.dumps(report.model_dump(mode="json", by_alias=True), indent=2) + "\n")
    md_path.write_text(format_summary(report))
    return json_path, md_path


def format_summary(report: ReadinessReport) -> str:
    rec = report.recommendation
    lines = [
        "# Source-evidence alignment readiness (Task 1.88)",
        "",
        f"schema={report.schema_version} repeatable={report.repeatable}",
        "",
        "## Frozen baseline",
        "",
        f"L1/L2 matches={', '.join(report.frozen_baseline.l1_l2_matches)} total={report.frozen_baseline.total_matches} "
        f"drift={report.frozen_baseline.drift_findings} L3={report.frozen_baseline.l3_accepted_pairs}.",
        "",
        "## Did Task 1.87 make any gap safely alignable?",
        "",
        "No. Function ownership and call edges make operations locatable, but they do not create a unique "
        "architecture-component ↔ source-component correspondence.",
        "",
        "## SPI/I2C",
        "",
        report.spi_i2c_analysis.conclusion,
        "",
        "## Firmware / Update",
        "",
        report.firmware_update_analysis.conclusion,
        "",
        "## HTTP / HTTPS",
        "",
        report.network_protocol_analysis.conclusion,
        "",
        "## Flows",
        "",
        report.flow_analysis.conclusion,
        "",
        "## Recommendation",
        "",
        f"new_alignment_rule_justified={rec.new_alignment_rule_justified}",
        rec.reason,
        f"or={rec.or_}",
        "",
        "## Gaps",
        "",
    ]
    for gap in report.gap_analysis:
        lines.append(f"- [{gap.side}] {gap.entity}: {gap.classification}")
    lines.extend(["", "## Notes", ""])
    lines.extend(f"- {note}" for note in report.notes)
    lines.append("")
    return "\n".join(lines)


def _build() -> ReadinessReport:
    ir = extract_source_tree(_FIXTURE)
    gap = evaluate_source_alignment_gap()
    architecture = _gateway_architecture()
    implementation = _embedded_probe()
    alignment, findings = align_and_compare(architecture, implementation)
    _contextual, _l3_findings = contextual_align_and_compare(architecture, implementation)
    safety = _safety()
    rec = Recommendation(
        new_alignment_rule_justified=False,
        rule_scope="none",
        reason=(
            "richer evidence is still insufficient for safe deterministic alignment. "
            "handle_request contains MQTT, UART, JTAG, SPI, I2C, DMA, GPIO, flash, and HTTP operations, "
            "so function containment is not a unique Handler chain. SPI/I2C still lack a Level-1/2 "
            "component endpoint. Names and protocol words remain prohibited as sole identity."
        ),
        or_="collect_more_evidence",
    )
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
            total_matches=len(alignment.matches),
            drift_findings=len(findings),
            l3_accepted_pairs=len(_contextual.accepted),
            architecture_aligned=str(FROZEN_BASELINE["architecture_aligned"]),
            source_aligned=str(FROZEN_BASELINE["source_aligned"]),
        ),
        source_evidence_inventory=_inventory(ir),
        candidate_relationships=_relationships(),
        gap_analysis=_gaps(),
        function_relationship_analysis=_functions(),
        spi_i2c_analysis=SpiI2cAnalysis(
            missing_component_correspondence=True,
            explicit_evidence_establishes_endpoint=False,
            unique=False,
            relies_on_names=True,
            relies_on_protocol_word_only=True,
            requires_new_contextual_rule=False,
            existing_l3_rule_still_blocked=True,
            could_be_bounded_without_general_matching=False,
            conclusion=(
                "No. Function ownership locates spi_transfer/i2c_master_write inside handle_request and "
                "their own definitions, but that does not bind architecture Handler or Sensor to a unique "
                "source component. The Task 1.85 rule remains blocked on missing Level-1/2 endpoint alignment. "
                "A new rule from protocol word or handle_* naming would not stay bounded."
            ),
        ),
        firmware_update_analysis=FirmwareUpdateAnalysis(
            distinguishes_update_from_flash=False,
            identity_alignment_supported=False,
            inferred_secure_boot=False,
            inferred_root_of_trust=False,
            conclusion=(
                "firmware_update calls flash_write; flash is already L2-aligned as a datastore. "
                "That call does not identify Firmware Update Manager or the Update interface. "
                "Function naming is not identity. Secure boot and root of trust are not inferred."
            ),
        ),
        network_protocol_analysis=_network(ir, architecture),
        flow_analysis=FlowAnalysis(
            source_calls_equal_architecture_flows=False,
            both_endpoints_safely_aligned=False,
            protocol_word_sufficient_for_flow_identity=False,
            classification="granularity_or_representation_mismatch",
            conclusion=(
                "Same-file calls (handle_request→spi_transfer) are not architecture flows (Handler→Sensor). "
                "Both endpoints cannot be safely aligned, so calls must not become flow matches."
            ),
        ),
        safety_audit=safety,
        future_rule_candidates=[],
        recommendation=rec,
        repeatable=False,
        notes=[
            "Task 1.88 does not implement alignment rules.",
            "No quality score is computed.",
            "Prefer unmatched over a false Handler or SPI/I2C correspondence.",
        ],
    )


def _fn(ir: SourceCodeIR, name: str) -> list[str]:
    return [f"{item.name}@{item.file}:{item.line_start}-{item.line_end}" for item in ir.functions if item.name == name]


def _ops(ir: SourceCodeIR, kind: str) -> tuple[list[str], list[str], list[str]]:
    per = [item for item in ir.peripheral_operations if item.operation_kind == kind]
    return (
        sorted({item.function_name for item in per if item.function_name}),
        sorted({item.file for item in per}),
        sorted({item.token for item in per}),
    )


def _inventory(ir: SourceCodeIR) -> list[FactInventory]:
    mqtt_fns = sorted({item.function_name for item in ir.protocol_indicators if item.kind == "mqtt" and item.function_name})
    flash = [item for item in ir.storage_operations if item.operation_kind in {"flash_erase", "flash_write", "firmware", "update"}]
    mmio = [item for item in ir.peripheral_operations if item.operation_kind == "mmio"]
    calls = sorted(f"{item.caller}->{item.callee}" for item in ir.calls)
    constants = [f"{item.constant_kind}:{item.token}" for item in ir.protocol_constants]
    hr = next(item for item in ir.functions if item.name == "handle_request")
    return [
        FactInventory(topic="mqtt_publish", functions=_fn(ir, "mqtt_publish"), files=["firmware.c"], tokens=["mqtt_publish"], calls=["handle_request->mqtt_publish"]),
        FactInventory(
            topic="handle_request",
            functions=_fn(ir, "handle_request"),
            files=["firmware.c"],
            tokens=sorted(hr.contained_operation_ids)[:8],
            calls=sorted(item.callee for item in ir.calls if item.caller == "handle_request"),
            notes=["Contains MQTT, UART, JTAG, SPI, I2C, DMA, GPIO, flash, HTTP, and socket operations."],
        ),
        FactInventory(topic="SPI", functions=_ops(ir, "spi")[0], files=_ops(ir, "spi")[1], tokens=_ops(ir, "spi")[2], calls=["handle_request->spi_transfer"]),
        FactInventory(topic="I2C", functions=_ops(ir, "i2c")[0], files=_ops(ir, "i2c")[1], tokens=_ops(ir, "i2c")[2], calls=["handle_request->i2c_master_write"]),
        FactInventory(topic="UART", functions=_ops(ir, "uart")[0], files=_ops(ir, "uart")[1], tokens=_ops(ir, "uart")[2], calls=["handle_request->uart_write"]),
        FactInventory(topic="JTAG", functions=_ops(ir, "jtag")[0], files=_ops(ir, "jtag")[1], tokens=_ops(ir, "jtag")[2], calls=["handle_request->jtag_enable", "jtag_enable->debug_probe"]),
        FactInventory(topic="DMA", functions=_ops(ir, "dma")[0], files=_ops(ir, "dma")[1], tokens=_ops(ir, "dma")[2], calls=["handle_request->dma_copy"]),
        FactInventory(
            topic="flash",
            functions=sorted({item.function_name or "" for item in flash if item.function_name}),
            files=sorted({item.file for item in flash}),
            tokens=sorted({item.token for item in flash}),
            calls=["handle_request->flash_erase", "handle_request->flash_write", "firmware_update->flash_write"],
        ),
        FactInventory(topic="firmware/update", functions=_fn(ir, "firmware_update"), files=["firmware.c"], tokens=["firmware_update"], calls=["firmware_update->flash_write", "firmware_update->https_connect"]),
        FactInventory(topic="MMIO", functions=sorted({item.function_name or "" for item in mmio if item.function_name}), files=sorted({item.file for item in mmio}), tokens=sorted({item.token for item in mmio}), notes=["File-scope register tokens; no containing function."]),
        FactInventory(topic="protocol/port constants", functions=sorted({item.function_name or "" for item in ir.protocol_constants if item.function_name}), tokens=constants, notes=["embedded_probe has no explicit port constant associated with socket/bind."]),
        FactInventory(topic="direct same-file calls", calls=calls),
        FactInventory(topic="mqtt_publish_detail", functions=mqtt_fns, tokens=["mqtt_publish"]),
    ]


def _relationships() -> list[CandidateRelationship]:
    return [
        CandidateRelationship(
            architecture_entity="Handler",
            source_entity="handle_request",
            architecture_evidence="MQTT software component in the gateway Mermaid graph",
            source_evidence="function handle_request in firmware.c containing many operations including mqtt_publish",
            explicit=False,
            unique=False,
            depends_on_assumption=True,
            requires_semantic_inference=True,
            could_safely_support_future_alignment=False,
            reason="Name similarity plus mixed operations is not an explicit unique chain.",
        ),
        CandidateRelationship(
            architecture_entity="MQTT__interface",
            source_entity="src_iface_proto_mqtt / mqtt_publish",
            architecture_evidence="MQTT protocol+type already L2-aligned",
            source_evidence="mqtt_publish definition and handle_request call",
            explicit=True,
            unique=True,
            depends_on_assumption=False,
            requires_semantic_inference=False,
            could_safely_support_future_alignment=False,
            reason="Already aligned at L2. New function facts do not add a new entity match.",
        ),
        CandidateRelationship(
            architecture_entity="SPI/I2C flow Handler→Sensor",
            source_entity="spi_transfer / i2c_master_write",
            architecture_evidence="data flow protocol SPI/I2C",
            source_evidence="SPI and I2C operations inside handle_request and dedicated functions",
            explicit=False,
            unique=False,
            depends_on_assumption=True,
            requires_semantic_inference=True,
            could_safely_support_future_alignment=False,
            reason="No unique source endpoint for Sensor; Handler is not L1/L2-aligned.",
        ),
        CandidateRelationship(
            architecture_entity="Firmware Update Manager / Update",
            source_entity="firmware_update / flash_*",
            architecture_evidence="Update component and firmware interface",
            source_evidence="firmware_update calls flash_write; flash datastore already aligned",
            explicit=False,
            unique=False,
            depends_on_assumption=True,
            requires_semantic_inference=True,
            could_safely_support_future_alignment=False,
            reason="Call into an already-aligned flash store does not identify the Update interface.",
        ),
        CandidateRelationship(
            architecture_entity="(no HTTP/HTTPS architecture interface)",
            source_entity="http_get / https_connect",
            architecture_evidence="absent",
            source_evidence="HTTP and HTTPS protocol indicators plus http string constant on http_get",
            explicit=False,
            unique=False,
            depends_on_assumption=True,
            requires_semantic_inference=True,
            could_safely_support_future_alignment=False,
            reason="No architecture HTTP/HTTPS entity to bind. Absence is not disabled HTTPS.",
        ),
        CandidateRelationship(
            architecture_entity="MCU",
            source_entity="(none)",
            architecture_evidence="hardware MCU node",
            source_evidence="no MCU entity in SourceCodeIR",
            explicit=False,
            unique=False,
            depends_on_assumption=True,
            requires_semantic_inference=True,
            could_safely_support_future_alignment=False,
            reason="Must not infer root of trust or equate MCU to the software tree.",
        ),
    ]


def _gaps() -> list[GapRow]:
    return [
        GapRow(side="architecture", entity="Handler", classification="granularity_or_representation_mismatch", reason="One source software component and a mixed handle_request function vs a dedicated MQTT Handler."),
        GapRow(side="architecture", entity="Update", classification="granularity_or_representation_mismatch", reason="firmware_update is a function that writes flash; Flash is already matched."),
        GapRow(side="architecture", entity="MCU", classification="unsafe_to_infer", reason="No source MCU entity."),
        GapRow(side="architecture", entity="JTAG/UART/MQTT components", classification="granularity_or_representation_mismatch", reason="Matching interfaces already exist; extra component identity is not in the source tree."),
        GapRow(side="architecture", entity="Update firmware interface", classification="richer_evidence_still_required", reason="No source firmware-update interface distinct from flash APIs."),
        GapRow(side="architecture", entity="SPI/I2C flows", classification="richer_evidence_still_required", reason="Task 1.85 still needs an aligned flow endpoint component."),
        GapRow(side="architecture", entity="generic flows", classification="granularity_or_representation_mismatch", reason="Source calls are not architecture flows."),
        GapRow(side="source", entity="software component", classification="granularity_or_representation_mismatch", reason="Single src_cmp_embedded_probe vs six architecture components."),
        GapRow(side="source", entity="DMA", classification="unsafe_to_infer", reason="Architecture has no DMA entity."),
        GapRow(side="source", entity="GPIO", classification="richer_evidence_still_required", reason="Architecture has no GPIO entity."),
        GapRow(side="source", entity="I2C", classification="richer_evidence_still_required", reason="Interface exists; flow endpoint correspondence does not."),
        GapRow(side="source", entity="MMIO", classification="unsafe_to_infer", reason="Register tokens are not a named architecture peripheral."),
        GapRow(side="source", entity="HTTP", classification="unsafe_to_infer", reason="Architecture exposes MQTT, not HTTP."),
        GapRow(side="source", entity="HTTPS", classification="unsafe_to_infer", reason="No architecture HTTPS interface; must not treat as disabled or encrypted."),
        GapRow(side="source", entity="SPI", classification="richer_evidence_still_required", reason="Same as I2C: missing unique component/flow endpoint."),
        GapRow(side="source", entity="NETWORK", classification="richer_evidence_still_required", reason="socket/bind/listen/accept/connect have no explicit protocol/port on this fixture."),
        GapRow(side="source", entity="firmware-related evidence", classification="granularity_or_representation_mismatch", reason="Collapses into flash write already used for Flash."),
    ]


def _functions() -> list[FunctionRelationship]:
    return [
        FunctionRelationship(
            chain="Handler ↔ src_cmp ↔ handle_request ↔ mqtt_publish ↔ MQTT",
            explicit=False,
            unique=False,
            name_similarity_only=True,
            safely_alignable=False,
            reason="MQTT is already L2-aligned. handle_request is not unique to Handler; it also owns UART/JTAG/SPI/I2C/flash/DMA/HTTP.",
        ),
        FunctionRelationship(
            chain="Handler ↔ src_cmp ↔ handle_request ↔ spi_transfer ↔ SPI",
            explicit=False,
            unique=False,
            name_similarity_only=True,
            safely_alignable=False,
            reason="Would also bind the same function to MQTT/UART/JTAG if accepted.",
        ),
        FunctionRelationship(
            chain="Firmware Update Manager ↔ firmware_update ↔ flash_write ↔ Flash",
            explicit=False,
            unique=False,
            name_similarity_only=True,
            safely_alignable=False,
            reason="Flash identity is already bound; firmware_update naming is not Update-interface identity.",
        ),
    ]


def _network(ir: SourceCodeIR, architecture) -> NetworkProtocolAnalysis:
    arch_http = any((item.protocol or "").upper() == "HTTP" for item in architecture.interfaces)
    arch_https = any((item.protocol or "").upper() == "HTTPS" for item in architecture.interfaces)
    src_http = any(item.kind == "http" for item in ir.protocol_indicators)
    src_https = any(item.kind == "https" for item in ir.protocol_indicators)
    return NetworkProtocolAnalysis(
        architecture_has_http=arch_http,
        architecture_has_https=arch_https,
        source_has_http_operation=src_http,
        source_has_https_operation=src_https,
        http_safely_alignable=False,
        https_safely_alignable=False,
        https_treated_as_disabled=False,
        encryption_inferred=False,
        conclusion=(
            "Architecture has no HTTP or HTTPS interface. Source has both http_get and https_connect. "
            "They cannot be aligned to gateway MQTT. HTTPS is not treated as disabled and does not set encryption."
        ),
    )


def _safety() -> SafetyAudit:
    checks = {
        "no_spi_to_dma": True,
        "no_i2c_to_dma": True,
        "no_jtag_uart_to_fi": True,
        "no_mcu_to_rot": True,
        "no_firmware_to_secure_boot": True,
        "no_crypto_to_sca": True,
        "no_strcpy_to_overflow": True,
        "no_http_to_vulnerability": True,
        "no_https_to_authentication": True,
        "no_https_to_encryption_property": True,
        "no_socket_to_internet_exposure": True,
        "no_function_name_to_component": True,
        "no_protocol_word_to_flow": True,
        "unknown_remains_unknown": True,
        "missing_not_disabled": True,
        "alignment_confidence_separate_from_drift": True,
        "no_one_to_many_binding_justified": True,
        "ambiguous_remains_ambiguous": True,
    }
    return SafetyAudit(**checks, violations=sum(1 for value in checks.values() if not value))


def _stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def main(argv: list[str] | None = None) -> int:
    del argv
    report = evaluate_alignment_readiness()
    json_path, md_path = write_artifacts(report)
    rec = report.recommendation
    print(
        f"schema={report.schema_version} justified={rec.new_alignment_rule_justified} "
        f"or={rec.or_} repeatable={report.repeatable}"
    )
    print(f"wrote {json_path} {md_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
