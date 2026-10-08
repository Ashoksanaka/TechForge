"""Task 1.87: report richer C/C++ SourceCodeIR facts. Not alignment."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from app.evaluation.project_evaluation import evaluate_project_scenario
from app.evaluation.source_alignment_evaluation import _results_dir
from app.extraction.source_code.extractor import extract_source_tree
from app.extraction.source_code.models import SourceCodeIR
from app.model.enums import ExtractionMethod, SourceType

SCHEMA_VERSION = "source_evidence_v1"
_FIXTURE = (
    Path(__file__).resolve().parents[2] / "tests" / "extraction" / "source_code" / "fixtures" / "embedded_probe"
)
_FORBIDDEN = (
    "fault injection",
    "root of trust",
    "side-channel",
    "side channel",
    "secure boot",
    "buffer overflow",
)


class ContainmentRow(BaseModel):
    model_config = ConfigDict(extra="forbid")

    topic: str
    functions: list[str] = Field(default_factory=list)
    tokens: list[str] = Field(default_factory=list)


class NegativeControls(BaseModel):
    model_config = ConfigDict(extra="forbid")

    comment_or_string_bait_creates_no_operation: bool
    unrelated_strings_are_not_protocol_constants: bool
    no_internet_exposure_inferred: bool
    no_authentication_inferred: bool
    no_encryption_inferred: bool


class SecurityInferenceAudit(BaseModel):
    model_config = ConfigDict(extra="forbid")

    forbidden_tokens_in_new_facts: list[str] = Field(default_factory=list)
    passed: bool


class GatewayFreeze(BaseModel):
    model_config = ConfigDict(extra="forbid")

    counts: tuple[int, int, int, int, int, int, int, int]
    passed: bool


class SourceEvidenceReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    task: str = "1.87"
    timestamp: str
    fixture: str
    source_file_count: int
    function_count: int
    operation_fact_count: int
    protocol_constant_count: int
    call_edge_count: int
    evidence_count: int
    evidence_types: list[str]
    containment: list[ContainmentRow] = Field(default_factory=list)
    negative_controls: NegativeControls
    repeatability: bool
    security_inference_audit: SecurityInferenceAudit
    gateway_freeze: GatewayFreeze
    notes: list[str] = Field(default_factory=list)


def evaluate_source_evidence(root: Path | None = None) -> SourceEvidenceReport:
    root = root or _FIXTURE
    first = extract_source_tree(root)
    second = extract_source_tree(root)
    left = first.model_dump(mode="json")
    right = second.model_dump(mode="json")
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
    new_facts = (
        [item.model_dump(mode="json") for item in first.network_operations]
        + [item.model_dump(mode="json") for item in first.peripheral_operations]
        + [item.model_dump(mode="json") for item in first.storage_operations]
        + [item.model_dump(mode="json") for item in first.protocol_constants]
    )
    blob = json.dumps(new_facts).lower()
    forbidden = [token for token in _FORBIDDEN if token in blob]
    types = sorted(
        {
            "function",
            "variable",
            "call",
            "include",
            "interface_indicator",
            "protocol_indicator",
            "security_api_indicator",
            "network_operation",
            "peripheral_operation",
            "storage_operation",
            "protocol_constant",
            "evidence",
        }
    )
    return SourceEvidenceReport(
        timestamp=_stamp(),
        fixture=root.name,
        source_file_count=len(first.files_analyzed),
        function_count=len(first.functions),
        operation_fact_count=len(first.network_operations) + len(first.peripheral_operations) + len(first.storage_operations),
        protocol_constant_count=len(first.protocol_constants),
        call_edge_count=len(first.calls),
        evidence_count=len(first.evidence),
        evidence_types=types,
        containment=_containment(first),
        negative_controls=_negatives(first),
        repeatability=left == right,
        security_inference_audit=SecurityInferenceAudit(forbidden_tokens_in_new_facts=forbidden, passed=not forbidden),
        gateway_freeze=GatewayFreeze(counts=counts, passed=counts == (6, 4, 8, 15, 58, 58, 117, 117)),
        notes=[
            "Task 1.87 records function ownership, endpoint/peripheral/storage context, associated constants, and same-file calls.",
            "Alignment, compare_drift, threat generation, and attack-surface rules were not changed.",
            "socket/connect do not establish exposure, authentication, or encryption.",
        ],
    )


def write_artifacts(report: SourceEvidenceReport, directory: Path | None = None) -> tuple[Path, Path]:
    directory = directory or _results_dir()
    directory.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    json_path = directory / f"source_evidence_{stamp}.json"
    md_path = directory / f"source_evidence_{stamp}_summary.md"
    json_path.write_text(json.dumps(report.model_dump(mode="json"), indent=2) + "\n")
    md_path.write_text(format_summary(report))
    return json_path, md_path


def format_summary(report: SourceEvidenceReport) -> str:
    lines = [
        "# Source evidence (Task 1.87)",
        "",
        f"schema={report.schema_version} fixture={report.fixture} repeatable={report.repeatability}",
        "",
        "## 1. What richer evidence was added",
        "",
        "Function ownership (file, line range, parent translation unit), network endpoint context,",
        "peripheral ownership context, flash/firmware operation context, protocol/port/address/device",
        "constants attached only to recognized operations, and same-file caller→callee edges.",
        "",
        "## 2. What facts are now explicitly represented",
        "",
        f"files={report.source_file_count} functions={report.function_count} "
        f"operations={report.operation_fact_count} constants={report.protocol_constant_count} "
        f"calls={report.call_edge_count} evidence={report.evidence_count}",
        "",
    ]
    for row in report.containment:
        lines.append(f"- {row.topic}: functions={', '.join(row.functions) or '(none)'} tokens={', '.join(row.tokens) or '(none)'}")
    lines.extend(
        [
            "",
            "## 3. What remains UNKNOWN",
            "",
            "Authentication, encryption, internet exposure, DMA-from-SPI, JTAG/UART fault injection,",
            "MCU root of trust, secure boot, and integrity/confidentiality are not inferred.",
            "Cross-file calls and whole-program graphs remain absent.",
            "",
            "## 4. Why this is useful for future alignment",
            "",
            "Later alignment can use containing functions and explicit tokens instead of inventing",
            "component correspondence from names. These facts are not consumed by alignment in this task.",
            "",
            "## 5. Alignment logic",
            "",
            "No alignment logic was changed.",
            "",
            f"gateway_freeze={report.gateway_freeze.counts} passed={report.gateway_freeze.passed}",
            f"security_inference_audit={report.security_inference_audit.passed}",
            "",
        ]
    )
    for note in report.notes:
        lines.append(f"- {note}")
    lines.append("")
    return "\n".join(lines)


def _containment(ir: SourceCodeIR) -> list[ContainmentRow]:
    def names(predicate) -> list[str]:
        return sorted({item.function_name for item in predicate if item.function_name})

    def tokens(predicate) -> list[str]:
        return sorted({item.token for item in predicate})

    mqtt = [item for item in ir.protocol_indicators if item.kind == "mqtt"]
    spi = [item for item in ir.peripheral_operations if item.operation_kind == "spi"]
    i2c = [item for item in ir.peripheral_operations if item.operation_kind == "i2c"]
    jtag = [item for item in ir.peripheral_operations if item.operation_kind == "jtag"]
    uart = [item for item in ir.peripheral_operations if item.operation_kind == "uart"]
    flash = [item for item in ir.storage_operations if item.operation_kind in {"flash_erase", "flash_write", "firmware", "update", "bootloader"}]
    dma = [item for item in ir.peripheral_operations if item.operation_kind == "dma"]
    mmio = [item for item in ir.peripheral_operations if item.operation_kind == "mmio"]
    calls = sorted({f"{item.caller}->{item.callee}" for item in ir.calls})
    constants = [f"{item.constant_kind}:{item.token}" for item in ir.protocol_constants]
    return [
        ContainmentRow(topic="MQTT", functions=names(mqtt), tokens=tokens(mqtt)),
        ContainmentRow(topic="SPI", functions=names(spi), tokens=tokens(spi)),
        ContainmentRow(topic="I2C", functions=names(i2c), tokens=tokens(i2c)),
        ContainmentRow(topic="JTAG", functions=names(jtag), tokens=tokens(jtag)),
        ContainmentRow(topic="UART", functions=names(uart), tokens=tokens(uart)),
        ContainmentRow(topic="flash/firmware", functions=names(flash), tokens=tokens(flash)),
        ContainmentRow(topic="DMA", functions=names(dma), tokens=tokens(dma)),
        ContainmentRow(topic="MMIO", functions=names(mmio), tokens=tokens(mmio)),
        ContainmentRow(topic="protocol_constants", functions=sorted({item.function_name or "" for item in ir.protocol_constants if item.function_name}), tokens=constants),
        ContainmentRow(topic="calls", functions=sorted({item.caller for item in ir.calls}), tokens=calls),
    ]


def _negatives(ir: SourceCodeIR) -> NegativeControls:
    new_fields = []
    for collection in (ir.network_operations, ir.peripheral_operations, ir.storage_operations, ir.protocol_constants):
        for item in collection:
            new_fields.extend(item.model_dump(mode="json").keys())
    bait_constants = [
        item
        for item in ir.protocol_constants
        if item.token in {"mqtt", "http", "https"} and item.associated_operation in {"comments_only"}
    ]
    return NegativeControls(
        comment_or_string_bait_creates_no_operation=not any(
            item.function_name == "comments_only" for item in (*ir.network_operations, *ir.peripheral_operations, *ir.storage_operations)
        ),
        unrelated_strings_are_not_protocol_constants=bait_constants == [],
        no_internet_exposure_inferred="exposure" not in new_fields and "internet" not in new_fields,
        no_authentication_inferred="authenticated" not in new_fields and "authentication" not in new_fields,
        no_encryption_inferred="encrypted" not in new_fields and "encryption" not in new_fields,
    )


def _stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def main(argv: list[str] | None = None) -> int:
    del argv
    report = evaluate_source_evidence()
    json_path, md_path = write_artifacts(report)
    print(
        f"schema={report.schema_version} ops={report.operation_fact_count} "
        f"constants={report.protocol_constant_count} repeatable={report.repeatability} "
        f"freeze={report.gateway_freeze.passed}"
    )
    print(f"wrote {json_path} {md_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
