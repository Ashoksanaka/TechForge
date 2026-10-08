"""Task 1.91: identify the next implementation artifact for unique correspondence.

Evaluation only. Does not add extractors, alignment rules, or schema changes.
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
from app.extraction.configuration import ConfigurationArtifact, ConfigurationComponent, ConfigurationInterface
from app.security.drift.contextual_alignment import contextual_align_and_compare
from app.security.drift.source_alignment import align_and_compare

SCHEMA_VERSION = "implementation_artifact_gap_v1"
Decision = Literal["NEW_ARTIFACT_JUSTIFIED", "CURRENT_ARTIFACTS_SUFFICIENT", "ARTIFACT_CONTRACT_GAP"]
Support = Literal["supported", "partial", "unsupported"]
Safety = Literal["safe_if_explicit", "unsafe"]


class ArtifactCapability(BaseModel):
    model_config = ConfigDict(extra="forbid")

    artifact_type: str
    support: Support
    parser_or_extractor: str | None
    notes: str


class CandidateArtifact(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    already_supported: Support
    parser_or_extractor: str | None
    unique_evidence_it_could_provide: str
    gaps_it_could_address: list[str]
    false_inference_risks: list[str]
    deterministic: bool


class GapMatrixRow(BaseModel):
    model_config = ConfigDict(extra="forbid")

    artifact: str
    explicit_fact: str
    architecture_gap: str
    source_gap: str
    required_identity_evidence: str
    ambiguity_risk: str
    safety: Safety


class BindabilityRow(BaseModel):
    model_config = ConfigDict(extra="forbid")

    entity_id: str
    kind: str
    stable_id: bool
    name: str
    protocol: str | None = None
    type: str | None = None
    endpoints: list[str] = Field(default_factory=list)
    implementation_bindable_identifier: bool
    notes: str


class ConfigurationPathAssessment(BaseModel):
    model_config = ConfigDict(extra="forbid")

    parser_exists: bool
    can_provide_component_ids: bool
    can_provide_interface_ids: bool
    can_provide_endpoint_ids: bool
    can_provide_service_registration: bool
    can_provide_device_registration: bool
    can_provide_protocol_port_binding: bool
    can_provide_implementation_references: bool
    missing: list[str]
    current_fields: list[str]


class MinimumArtifactContract(BaseModel):
    model_config = ConfigDict(extra="forbid")

    artifact_type: str
    minimal_input_example: str
    required_fields: list[str]
    optional_fields: list[str]
    identity_fields: list[str]
    endpoint_fields: list[str]
    provenance_requirements: list[str]
    ambiguity_behavior: str
    unsupported_cases: list[str]
    must_not_infer: list[str]


class DecisionRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    outcome: Decision
    reason: str
    recommended_next_task: str | None


class ImplementationArtifactGapReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    task: str = "1.91"
    timestamp: str
    current_artifact_inventory: list[ArtifactCapability]
    candidate_artifacts: list[CandidateArtifact]
    gateway_gap_matrix: list[GapMatrixRow]
    architecture_bindability: list[BindabilityRow]
    configuration_path_assessment: ConfigurationPathAssessment
    minimum_artifact_contract: MinimumArtifactContract
    safety_requirements: list[str]
    decision: DecisionRecord
    recommended_next_task: str | None
    frozen_matches: list[str]
    gateway_freeze: tuple[int, int, int, int, int, int, int, int]
    gateway_freeze_passed: bool
    repeatable: bool
    notes: list[str] = Field(default_factory=list)


def evaluate_implementation_artifact_gap() -> ImplementationArtifactGapReport:
    first = _build()
    second = _build()
    left = first.model_dump(mode="json")
    right = second.model_dump(mode="json")
    left.pop("timestamp")
    right.pop("timestamp")
    first.repeatable = left == right
    first.timestamp = _stamp()
    return first


def write_artifacts(report: ImplementationArtifactGapReport, directory: Path | None = None) -> tuple[Path, Path]:
    directory = directory or _results_dir()
    directory.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    json_path = directory / f"implementation_artifact_gap_{stamp}.json"
    md_path = directory / f"implementation_artifact_gap_{stamp}_summary.md"
    json_path.write_text(json.dumps(report.model_dump(mode="json"), indent=2) + "\n")
    md_path.write_text(format_summary(report))
    return json_path, md_path


def format_summary(report: ImplementationArtifactGapReport) -> str:
    return "\n".join(
        [
            "# Implementation-artifact gap (Task 1.91)",
            "",
            f"schema={report.schema_version} decision={report.decision.outcome} repeatable={report.repeatable}",
            "",
            "## 1. Why current C/C++ source cannot provide the missing correspondence",
            "",
            "embedded_probe is one software tree. handle_request owns MQTT plus UART/JTAG/SPI/I2C/flash/DMA/HTTP.",
            "Namespaces/classes are source spelling. Protocol tokens already supply L1/L2 MQTT/JTAG/UART/Flash.",
            "They do not uniquely bind Handler, Sensor, Update, MCU, or SPI/I2C flow endpoints.",
            "",
            "## 2. Which artifact could provide it",
            "",
            "The project already has an explicit JSON configuration extractor. That is the right category:",
            "stable architecture IDs plus optional implementation bindings. The current schema cannot record",
            "those bindings (no implementation references, endpoints, service/device registration, or ports).",
            "",
            "## 3. What exact explicit evidence is required",
            "",
            "Records of the form architecture_entity_id + implementation_entity_id (and optional endpoint fields)",
            "with configuration provenance. Example: Handler binds to a named source function/module ID;",
            "Handler→Sensor SPI/I2C flow binds to an explicit bus/device pair.",
            "",
            "## 4. What must not be inferred",
            "",
            *(f"- {item}" for item in report.safety_requirements),
            "",
            "## 5. Single recommended next implementation step",
            "",
            report.recommended_next_task or "(none)",
            "",
            f"gateway_freeze={report.gateway_freeze} passed={report.gateway_freeze_passed}",
            "",
            *(f"- {note}" for note in report.notes),
            "",
        ]
    )


def _build() -> ImplementationArtifactGapReport:
    architecture = _gateway_architecture()
    implementation = _embedded_probe()
    alignment, findings = align_and_compare(architecture, implementation)
    contextual, _ = contextual_align_and_compare(architecture, implementation)
    gap = evaluate_source_alignment_gap()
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
    contract = _contract()
    decision = DecisionRecord(
        outcome="ARTIFACT_CONTRACT_GAP",
        reason=(
            "C/C++ source and structure cannot uniquely bind Handler/Sensor/Update/MCU. "
            "JSON configuration already exists and already matches architecture by exact ID, "
            "but its schema has no implementation_ref, endpoint, service, device, or port fields. "
            "Expand that contract before inventing a new artifact family. "
            f"L3={len(contextual.accepted)} drift={len(findings)} source_components={gap.source_coverage.components}."
        ),
        recommended_next_task=contract.artifact_type,
    )
    return ImplementationArtifactGapReport(
        timestamp=_stamp(),
        current_artifact_inventory=_inventory(),
        candidate_artifacts=_candidates(),
        gateway_gap_matrix=_matrix(),
        architecture_bindability=_bindability(architecture),
        configuration_path_assessment=_config_assessment(),
        minimum_artifact_contract=contract,
        safety_requirements=_safety(),
        decision=decision,
        recommended_next_task=(
            "Extend ConfigurationArtifact with optional explicit identity-binding records: "
            "architecture_entity_id, implementation_entity_id, optional endpoint/protocol/port fields, "
            "and configuration provenance. Do not infer bindings from names. Do not implement alignment heuristics."
        ),
        frozen_matches=list(FROZEN_BASELINE["matched_entities"]),
        gateway_freeze=counts,
        gateway_freeze_passed=counts == (6, 4, 8, 15, 58, 58, 117, 117),
        repeatable=False,
        notes=[
            "Task 1.91 does not modify configuration.py or alignment.",
            "MQTT/JTAG/UART/Flash remain the only L1/L2 source matches.",
            "Build metadata, device trees, and Docker compose are not project extractors.",
        ],
    )


def _inventory() -> list[ArtifactCapability]:
    return [
        ArtifactCapability(artifact_type="C/C++ source", support="supported", parser_or_extractor="extract_source_tree", notes="SourceCodeIR plus canonical one-component projection."),
        ArtifactCapability(artifact_type="Mermaid architecture", support="supported", parser_or_extractor="parse_mermaid / build_canonical_model", notes="Intended architecture path."),
        ArtifactCapability(artifact_type="observed Mermaid", support="supported", parser_or_extractor="parse_mermaid", notes="Observed overlay when supplied instead of configuration."),
        ArtifactCapability(artifact_type="explicit JSON configuration", support="partial", parser_or_extractor="build_configuration_model", notes="Exact IDs and optional security fields only."),
        ArtifactCapability(artifact_type="source headers / structure / operations / calls", support="supported", parser_or_extractor="SourceCodeIR structural units and 1.87 facts", notes="Source spelling, not architecture identity."),
        ArtifactCapability(artifact_type="build/deployment metadata", support="unsupported", parser_or_extractor=None, notes="No extractor."),
        ArtifactCapability(artifact_type="device-tree / driver tables", support="unsupported", parser_or_extractor=None, notes="No extractor."),
        ArtifactCapability(artifact_type="container/service definitions", support="unsupported", parser_or_extractor=None, notes="docker-compose.yml is packaging, not an analysis input."),
    ]


def _candidates() -> list[CandidateArtifact]:
    return [
        CandidateArtifact(
            name="explicit JSON configuration (existing path)",
            already_supported="partial",
            parser_or_extractor="app.extraction.configuration.build_configuration_model",
            unique_evidence_it_could_provide="Exact architecture IDs plus, if schema grows, implementation_entity_id and endpoints.",
            gaps_it_could_address=["Handler", "Sensor", "Update", "SPI/I2C flows", "software component"],
            false_inference_risks=["Treating omitted encryption as disabled", "Using names without IDs"],
            deterministic=True,
        ),
        CandidateArtifact(
            name="build/deployment metadata",
            already_supported="unsupported",
            parser_or_extractor=None,
            unique_evidence_it_could_provide="Executable/module names if they equal architecture IDs; usually they do not.",
            gaps_it_could_address=["software component"],
            false_inference_risks=["File/executable name as Handler/Sensor identity"],
            deterministic=True,
        ),
        CandidateArtifact(
            name="device/peripheral registration tables",
            already_supported="unsupported",
            parser_or_extractor=None,
            unique_evidence_it_could_provide="device ID → driver/function if the table names architecture entities.",
            gaps_it_could_address=["Sensor", "SPI/I2C flows", "MCU"],
            false_inference_risks=["Numeric I2C address 0x50 as Sensor identity"],
            deterministic=True,
        ),
        CandidateArtifact(
            name="application/service registration",
            already_supported="unsupported",
            parser_or_extractor=None,
            unique_evidence_it_could_provide="service ID → function/topic if IDs match architecture Handler/MQTT.",
            gaps_it_could_address=["Handler", "MQTT already matched"],
            false_inference_risks=["Topic string mqtt as MQTT component identity (already L2)"],
            deterministic=True,
        ),
        CandidateArtifact(
            name="firmware/update configuration",
            already_supported="unsupported",
            parser_or_extractor=None,
            unique_evidence_it_could_provide="slot/image ID → Update component if explicit.",
            gaps_it_could_address=["Update", "Update interface", "firmware/update operations"],
            false_inference_risks=["firmware_update function name as Update Manager"],
            deterministic=True,
        ),
    ]


def _matrix() -> list[GapMatrixRow]:
    return [
        GapMatrixRow(artifact="C/C++ source", explicit_fact="functions/operations/structure", architecture_gap="Handler", source_gap="software component", required_identity_evidence="unique Handler↔function/module ID", ambiguity_risk="handle_request is mixed", safety="unsafe"),
        GapMatrixRow(artifact="C/C++ source", explicit_fact="spi_transfer/i2c_master_write", architecture_gap="SPI/I2C flows", source_gap="SPI/I2C", required_identity_evidence="aligned flow endpoints", ambiguity_risk="protocol word only", safety="unsafe"),
        GapMatrixRow(artifact="C/C++ source", explicit_fact="firmware_update/flash_*", architecture_gap="Update", source_gap="firmware/update operations", required_identity_evidence="Update interface ID distinct from Flash", ambiguity_risk="flash already L2", safety="unsafe"),
        GapMatrixRow(artifact="C/C++ source", explicit_fact="http_get/https_connect", architecture_gap="(no HTTP/HTTPS architecture entity)", source_gap="HTTP/HTTPS", required_identity_evidence="architecture HTTP/HTTPS IDs", ambiguity_risk="absent ≠ disabled", safety="unsafe"),
        GapMatrixRow(artifact="JSON configuration (current schema)", explicit_fact="component/interface/datastore ids", architecture_gap="Handler if id=Handler", source_gap="not bound to source functions", required_identity_evidence="implementation_entity_id", ambiguity_risk="ID-only overlay ignores C/C++", safety="safe_if_explicit"),
        GapMatrixRow(artifact="JSON configuration (extended bindings)", explicit_fact="architecture_entity_id + implementation_entity_id", architecture_gap="Handler/Sensor/Update/SPI-I2C endpoints", source_gap="software component / SPI/I2C", required_identity_evidence="explicit unique pair plus provenance", ambiguity_risk="one-to-many if duplicates allowed", safety="safe_if_explicit"),
        GapMatrixRow(artifact="device registration table", explicit_fact="device ID → driver", architecture_gap="Sensor / MCU", source_gap="SPI/I2C / GPIO / MMIO / DMA", required_identity_evidence="architecture entity ID in the table", ambiguity_risk="bus address without component ID", safety="safe_if_explicit"),
        GapMatrixRow(artifact="build/deployment metadata", explicit_fact="module/executable name", architecture_gap="software component", source_gap="software component", required_identity_evidence="name equals architecture ID", ambiguity_risk="filename identity", safety="unsafe"),
        GapMatrixRow(artifact="firmware/update configuration", explicit_fact="slot → image/component", architecture_gap="Update / Update interface", source_gap="firmware/update operations", required_identity_evidence="Update ID in the config", ambiguity_risk="secure-boot inference", safety="safe_if_explicit"),
    ]


def _bindability(architecture) -> list[BindabilityRow]:
    rows: list[BindabilityRow] = []
    for item in architecture.components:
        rows.append(
            BindabilityRow(
                entity_id=item.id,
                kind="component",
                stable_id=True,
                name=item.name,
                implementation_bindable_identifier=True,
                notes="Mermaid node ID is stable. No implementation_ref on the architecture artifact.",
            )
        )
    for item in architecture.interfaces:
        rows.append(
            BindabilityRow(
                entity_id=item.id,
                kind="interface",
                stable_id=True,
                name=item.name,
                protocol=item.protocol,
                type=str(item.type.value) if item.type is not None else None,
                implementation_bindable_identifier=True,
                notes="Protocol/type present for MQTT/JTAG/UART. SPI/I2C is not an interface on this diagram.",
            )
        )
    for item in architecture.data_stores:
        rows.append(
            BindabilityRow(
                entity_id=item.id,
                kind="datastore",
                stable_id=True,
                name=item.name,
                implementation_bindable_identifier=True,
                notes="Flash datastore ID is bindable; already L2-matched to source flash.",
            )
        )
    for item in architecture.data_flows:
        rows.append(
            BindabilityRow(
                entity_id=item.id,
                kind="flow",
                stable_id=True,
                name=item.id,
                protocol=item.protocol,
                endpoints=[item.source, item.destination],
                implementation_bindable_identifier=bool(item.source and item.destination),
                notes="Endpoints exist. SPI/I2C protocol is on the flow, not a dedicated interface ID.",
            )
        )
    return rows


def _config_assessment() -> ConfigurationPathAssessment:
    component_fields = list(ConfigurationComponent.model_fields)
    interface_fields = list(ConfigurationInterface.model_fields)
    artifact_fields = list(ConfigurationArtifact.model_fields)
    return ConfigurationPathAssessment(
        parser_exists=True,
        can_provide_component_ids=True,
        can_provide_interface_ids=True,
        can_provide_endpoint_ids=False,
        can_provide_service_registration=False,
        can_provide_device_registration=False,
        can_provide_protocol_port_binding=False,
        can_provide_implementation_references=False,
        missing=[
            "implementation_entity_id / implementation_ref",
            "endpoint IDs (host/port/path/topic)",
            "service registration records",
            "device registration records",
            "protocol+port bindings distinct from interface.protocol",
            "data_flows",
            "source file/function references",
        ],
        current_fields=sorted(set(artifact_fields + component_fields + interface_fields + ["datastores.id", "datastores.encrypted"])),
    )


def _contract() -> MinimumArtifactContract:
    return MinimumArtifactContract(
        artifact_type="explicit_configuration_identity_binding",
        minimal_input_example=(
            '{"bindings":[{"architecture_entity_id":"Handler",'
            '"implementation_entity_id":"src_fn_firmware_c_sensor_dispatch",'
            '"implementation_kind":"function","evidence_id":"cfg_bind_Handler"}]}'
        ),
        required_fields=["architecture_entity_id", "implementation_entity_id", "evidence_id"],
        optional_fields=["implementation_kind", "endpoint_id", "protocol", "port", "bus", "device_id", "flow_id"],
        identity_fields=["architecture_entity_id", "implementation_entity_id"],
        endpoint_fields=["endpoint_id", "protocol", "port", "bus", "device_id", "flow_id"],
        provenance_requirements=[
            "source_type=configuration",
            "extraction_method=parser",
            "artifact name",
            "deterministic evidence id",
        ],
        ambiguity_behavior="If two bindings share one architecture_entity_id or one implementation_entity_id, leave unmatched.",
        unsupported_cases=[
            "Name-only rows",
            "Protocol-only rows without entity IDs",
            "Overloaded implementation IDs",
            "Inferred Handler from handle_request",
        ],
        must_not_infer=[
            "UNKNOWN ≠ disabled",
            "absence ≠ negative security property",
            "HTTPS ≠ encryption enabled",
            "socket ≠ internet exposure",
            "function name ≠ component identity",
            "file name ≠ component identity",
            "SPI/I2C ≠ DMA",
            "JTAG/UART ≠ fault injection",
            "MCU ≠ root of trust",
            "firmware ≠ secure boot",
        ],
    )


def _safety() -> list[str]:
    return [
        "UNKNOWN remains UNKNOWN; missing config fields are not disabled",
        "absence is not a negative security property",
        "a binding record is candidate correspondence until uniqueness checks pass",
        "ambiguous bindings stay unmatched",
        "alignment confidence is not drift confidence",
        "one source entity cannot bind multiple architecture entities unless the artifact says so explicitly",
        "protocol agreement alone is insufficient for endpoint identity",
        "function names and file names are not component identity",
    ]


def _stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def main(argv: list[str] | None = None) -> int:
    del argv
    report = evaluate_implementation_artifact_gap()
    json_path, md_path = write_artifacts(report)
    print(f"schema={report.schema_version} decision={report.decision.outcome} freeze={report.gateway_freeze_passed}")
    print(f"wrote {json_path} {md_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
