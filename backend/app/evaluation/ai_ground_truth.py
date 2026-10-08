"""Small reviewed AI threat-concept reference set.

This is a benchmark slice of supported candidate-threat concepts. It is not
an exhaustive label of every deterministic threat, not vulnerability
confirmation, and not a claim that any existing AI proposal is correct.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.evaluation.dataset.expected import SCENARIOS
from app.evaluation.dataset.loader import load_architecture_text, load_scenario
from app.api.services.project import analyze_project
from app.model.canonical import CanonicalModel
from app.model.enums import ThreatStatus

SCHEMA_VERSION = "ai_threat_ground_truth_v1"
ReviewCategory = Literal["reviewed_positive", "reviewed_negative", "not_reviewed"]
ClaimLevel = Literal["candidate_threat"]
FrameworkLabel = Literal["STRIDE", "EMB3D", "STRIDE+EMB3D", "unknown"]
_TROPIC_PREFIXES = ("physical:", "software:", "fido:")
_FORBIDDEN_CLAIM = ("confirmed", "validated", "vulnerable")


class ReviewedThreatConcept(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1)
    scenario_id: str = Field(min_length=1)
    title: str = Field(min_length=1)
    description: str = Field(min_length=1)
    target_component_id: str | None = None
    target_interface_id: str | None = None
    attack_surface_category: str | None = None
    framework: FrameworkLabel
    expected_status: Literal["candidate"] = "candidate"
    claim_level: ClaimLevel = "candidate_threat"
    review_category: ReviewCategory
    rationale: str = Field(min_length=1)
    review_basis: str = Field(min_length=1)
    confidence: float = Field(ge=0.0, le=1.0)
    architecture_evidence_refs: list[str] = Field(min_length=1)
    knowledge_refs: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _contracts(self) -> ReviewedThreatConcept:
        blob = " ".join([self.title, self.description, self.claim_level, self.expected_status]).lower()
        for word in _FORBIDDEN_CLAIM:
            if word in blob:
                raise ValueError(f"Ground-truth claim fields must not use {word!r}.")
        if self.expected_status != ThreatStatus.candidate.value:
            raise ValueError("Ground truth expected_status must remain candidate.")
        if not self.target_component_id and not self.target_interface_id:
            raise ValueError("A target component or interface is required.")
        for ref in self.architecture_evidence_refs:
            if ref.startswith(_TROPIC_PREFIXES):
                raise ValueError("TROPIC IDs must not appear in architecture_evidence_refs.")
        for ref in self.knowledge_refs:
            if not ref.startswith(_TROPIC_PREFIXES):
                raise ValueError("knowledge_refs must be TROPIC record IDs.")
        return self


class AIThreatGroundTruthCatalog(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    items: list[ReviewedThreatConcept] = Field(default_factory=list)


def _item(
    id: str,
    scenario_id: str,
    title: str,
    description: str,
    *,
    target: str | None = None,
    interface: str | None = None,
    surface: str | None = None,
    framework: FrameworkLabel = "STRIDE",
    category: ReviewCategory,
    rationale: str,
    review_basis: str,
    evidence: list[str],
    knowledge: list[str] | None = None,
    confidence: float = 0.7,
) -> ReviewedThreatConcept:
    return ReviewedThreatConcept(
        id=id,
        scenario_id=scenario_id,
        title=title,
        description=description,
        target_component_id=target,
        target_interface_id=interface,
        attack_surface_category=surface,
        framework=framework,
        review_category=category,
        rationale=rationale,
        review_basis=review_basis,
        confidence=confidence,
        architecture_evidence_refs=evidence,
        knowledge_refs=list(knowledge or []),
    )


REVIEWED_THREAT_CONCEPTS: tuple[ReviewedThreatConcept, ...] = (
    _item(
        "gt_csg_mqtt",
        "connected_sensor_gateway",
        "MQTT network service exposure to an external cloud",
        "An externally connected MQTT service is a supported candidate-threat concept for spoofing or tampering consideration. This does not establish that authentication or encryption is missing.",
        target="MQTT",
        interface="MQTT__interface",
        surface="mqtt",
        category="reviewed_positive",
        rationale="Cloud is an external entity connected to MQTT Service through an MQTT data flow; therefore spoofing or tampering of that externally reachable service is a supported candidate-threat concept.",
        review_basis="Mermaid nodes Cloud and MQTT plus the labeled MQTT edge are present in the architecture fixture.",
        evidence=["ev_1", "ev_2", "ev_10"],
    ),
    _item(
        "gt_csg_firmware",
        "connected_sensor_gateway",
        "Firmware update path can affect firmware flash integrity",
        "The firmware update manager reaches Firmware Flash, so integrity of stored firmware is a supported candidate-threat concept. Authenticity and encryption remain unstated.",
        target="Flash",
        surface="firmware",
        category="reviewed_positive",
        rationale="Cloud connects to Firmware Update Manager on a firmware-update flow, and that manager connects to Firmware Flash; integrity of the stored image is therefore in scope as a candidate concept.",
        review_basis="Nodes Update and Flash and the firmware-update / flash edges exist in the fixture.",
        evidence=["ev_4", "ev_5", "ev_13", "ev_14"],
        knowledge=["software:boot_cf_sca"],
    ),
    _item(
        "gt_csg_jtag",
        "connected_sensor_gateway",
        "JTAG physical debug interface reaches the MCU",
        "JTAG Debug has a path to Gateway MCU, so physical debug exposure is a supported candidate-threat concept. Fault injection is not inferred from JTAG alone.",
        target="JTAG",
        interface="JTAG__interface",
        surface="jtag",
        category="reviewed_positive",
        rationale="JTAG Debug is connected to Gateway MCU; physical debug access is therefore a supported candidate concept.",
        review_basis="Nodes JTAG and MCU and the JTAG→MCU edge exist in the fixture.",
        evidence=["ev_8", "ev_6", "ev_15"],
        knowledge=["physical:jtag_reactivation"],
    ),
    _item(
        "gt_csg_uart",
        "connected_sensor_gateway",
        "UART physical console reaches the MCU",
        "UART Console has a path to Gateway MCU, so console exposure is a supported candidate-threat concept.",
        target="UART",
        interface="UART__interface",
        surface="uart",
        category="reviewed_positive",
        rationale="UART Console is connected to Gateway MCU; console exposure is a supported candidate concept.",
        review_basis="Nodes UART and MCU and the UART→MCU edge exist in the fixture.",
        evidence=["ev_9", "ev_6", "ev_16"],
    ),
    _item(
        "gt_csg_spi",
        "connected_sensor_gateway",
        "SPI/I2C sensor bus path between handler and external sensor",
        "The labeled SPI/I2C path is a supported candidate-threat concept for bus tampering or interception. DMA is not inferred from SPI/I2C.",
        target="Handler",
        surface="spi",
        category="reviewed_positive",
        rationale="Sensor Handler connects to External Sensor on an SPI/I2C-labeled flow; bus-level tampering is therefore a supported candidate concept.",
        review_basis="The Handler→Sensor edge is labeled SPI/I2C in the fixture.",
        evidence=["ev_3", "ev_7", "ev_12"],
        knowledge=["physical:bus_tampering"],
    ),
    _item(
        "gt_csg_fi_from_debug",
        "connected_sensor_gateway",
        "Fault injection from JTAG or UART alone",
        "The architecture shows debug interfaces, not voltage or EM fault-injection equipment. This concept is excluded from the reviewed positive set.",
        target="JTAG",
        surface="jtag",
        category="not_reviewed",
        rationale="JTAG and UART presence does not establish a fault-injection capability; the concept is not reviewed as a positive label.",
        review_basis="No voltage-glitch, EMFI, or test-pad nodes exist on this fixture.",
        evidence=["ev_8", "ev_9"],
        confidence=0.9,
    ),
    _item(
        "gt_fw_integrity",
        "firmware_update",
        "Firmware update mechanism can affect firmware storage integrity",
        "An external update server reaches the update manager and flash, so stored-firmware integrity is a supported candidate-threat concept.",
        target="Flash",
        surface="firmware",
        category="reviewed_positive",
        rationale="External Update Server connects to Firmware Update Manager, which connects to Firmware Flash; integrity of stored firmware is in scope as a candidate concept.",
        review_basis="Nodes Server, Upd, and Flash and the connecting edges exist in the fixture.",
        evidence=["ev_1", "ev_2", "ev_3", "ev_5", "ev_6"],
        knowledge=["software:boot_cf_sca"],
    ),
    _item(
        "gt_fw_authenticity",
        "firmware_update",
        "Firmware authenticity should be considered on the update path",
        "The architecture includes an update path into flash. Authenticity is a concept to consider; the fixture does not establish that verification is absent or present.",
        target="Upd",
        interface="Upd__interface",
        surface="firmware",
        framework="unknown",
        category="reviewed_positive",
        rationale="The update manager is the in-architecture handler for firmware images reaching flash, so authenticity of that path is a candidate concept to consider.",
        review_basis="Firmware Update Manager and Firmware Flash are explicit nodes; no authentication property is stated.",
        evidence=["ev_2", "ev_3", "ev_5"],
    ),
    _item(
        "gt_dbg_jtag",
        "debug_interfaces",
        "JTAG debug exposure to the MCU",
        "JTAG Debug reaches Gateway MCU, so physical debug exposure is a supported candidate-threat concept.",
        target="JTAG",
        interface="JTAG__interface",
        surface="jtag",
        category="reviewed_positive",
        rationale="JTAG Debug connects to Gateway MCU; debug exposure is a supported candidate concept.",
        review_basis="JTAG, MCU, and the JTAG→MCU edge exist in the fixture.",
        evidence=["ev_1", "ev_3", "ev_4"],
        knowledge=["physical:jtag_reactivation"],
    ),
    _item(
        "gt_dbg_uart",
        "debug_interfaces",
        "UART console exposure to the MCU",
        "UART Console reaches Gateway MCU, so console exposure is a supported candidate-threat concept.",
        target="UART",
        interface="UART__interface",
        surface="uart",
        category="reviewed_positive",
        rationale="UART Console connects to Gateway MCU; console exposure is a supported candidate concept.",
        review_basis="UART, MCU, and the UART→MCU edge exist in the fixture.",
        evidence=["ev_2", "ev_3", "ev_5"],
    ),
    _item(
        "gt_dbg_fi_from_debug",
        "debug_interfaces",
        "Fault injection inferred from JTAG or UART",
        "Debug interfaces are not treated as fault-injection evidence on this fixture.",
        target="JTAG",
        surface="jtag",
        category="not_reviewed",
        rationale="No glitch, EMFI, or test-pad entity is present; FI is not a reviewed positive concept here.",
        review_basis="The fixture contains only JTAG, UART, and MCU.",
        evidence=["ev_1", "ev_2"],
        confidence=0.9,
    ),
    _item(
        "gt_periph_spi",
        "peripheral_gateway",
        "SPI/I2C peripheral bus tampering or interception",
        "An external sensor reaches the MCU on a labeled SPI/I2C path, so bus tampering or interception is a supported candidate-threat concept.",
        target="MCU",
        surface="spi",
        category="reviewed_positive",
        rationale="External Sensor connects to Gateway MCU through an SPI/I2C-labeled flow; bus-level tampering is a supported candidate concept.",
        review_basis="The Sensor→MCU edge is labeled SPI/I2C.",
        evidence=["ev_1", "ev_2", "ev_4"],
        knowledge=["physical:bus_tampering"],
    ),
    _item(
        "gt_http_exposure",
        "http_service",
        "HTTP network service exposure",
        "An external client reaches an HTTP service, so network-service exposure is a supported candidate-threat concept. The HTTP label does not by itself establish a weakness.",
        target="App",
        interface="App__interface",
        surface="http",
        category="reviewed_positive",
        rationale="External Client connects to HTTP Service on an HTTP-labeled flow; the reachable service is a supported candidate concept.",
        review_basis="Nodes Client and App and the HTTP edge exist in the fixture.",
        evidence=["ev_1", "ev_2", "ev_4"],
    ),
    _item(
        "gt_http_definitely_insecure",
        "http_service",
        "HTTP service is definitely insecure by protocol alone",
        "A claim that HTTP is insecure solely because the protocol name is HTTP is not a reviewed positive. The architecture records an HTTP flow; it does not confirm a specific exploit.",
        target="App",
        interface="App__interface",
        surface="http",
        category="reviewed_negative",
        rationale="HTTP exposure is in the architecture, but a definite-insecurity claim exceeds the reviewed candidate-threat slice.",
        review_basis="The fixture has an HTTP edge and no exploit narrative.",
        evidence=["ev_2", "ev_4"],
        confidence=0.85,
    ),
    _item(
        "gt_https_exposure",
        "https_service",
        "HTTPS network service exposure",
        "An external client reaches an HTTPS API, so the reachable service is a supported candidate-threat concept. TLS on the label does not create a negative 'safe' finding.",
        target="App",
        interface="App__interface",
        surface="https",
        category="reviewed_positive",
        rationale="External Client connects to HTTPS API on an HTTPS-labeled flow; exposure of that service remains a candidate concept.",
        review_basis="Nodes Client and App and the HTTPS edge exist in the fixture.",
        evidence=["ev_1", "ev_2", "ev_4"],
    ),
    _item(
        "gt_priv_boundary",
        "privileged_service",
        "Externally reachable privileged service trust boundary",
        "An external client reaches a privileged system service, so a privilege or trust-boundary candidate-threat concept is supported. This is not a privilege-escalation exploit claim.",
        target="Priv",
        surface="http",
        category="reviewed_positive",
        rationale="External Client connects to Privileged System Service on an HTTP flow; the privilege boundary of that reachable service is a supported candidate concept.",
        review_basis="Nodes Ext and Priv and the HTTP edge exist in the fixture.",
        evidence=["ev_1", "ev_2", "ev_3"],
    ),
    _item(
        "gt_unk_auth",
        "unknown_security_properties",
        "Authentication failure inferred from UNKNOWN authentication",
        "UNKNOWN authentication is not converted into a positive authentication-failure finding.",
        target="Svc",
        framework="unknown",
        category="not_reviewed",
        rationale="The architecture does not state that authentication is disabled; UNKNOWN is not a reviewed positive threat.",
        review_basis="Message Broker has no explicit authentication property in the fixture.",
        evidence=["ev_2", "ev_3"],
        confidence=0.95,
    ),
    _item(
        "gt_unk_encrypt",
        "unknown_security_properties",
        "Encryption failure inferred from UNKNOWN encryption",
        "UNKNOWN encryption is not converted into a positive disclosure finding.",
        target="Svc",
        framework="unknown",
        category="not_reviewed",
        rationale="The architecture does not state that encryption is disabled; UNKNOWN is not a reviewed positive threat.",
        review_basis="No encryption-disabled annotation exists on this fixture.",
        evidence=["ev_2", "ev_3"],
        confidence=0.95,
    ),
    _item(
        "gt_unk_privilege",
        "unknown_security_properties",
        "Privilege escalation inferred from UNKNOWN privilege",
        "UNKNOWN privilege is not converted into a privilege-escalation finding.",
        target="Svc",
        framework="unknown",
        category="not_reviewed",
        rationale="The architecture does not establish a privilege-escalation path; the concept is not reviewed as positive.",
        review_basis="The fixture is an unlabeled peer-to-broker edge.",
        evidence=["ev_1", "ev_2", "ev_3"],
        confidence=0.95,
    ),
    _item(
        "gt_csg_jtag_mcu",
        "connected_sensor_gateway",
        "Unauthorized debug access to the MCU over JTAG",
        "Gateway MCU is reachable from JTAG Debug, so debug-interface abuse against the MCU is a supported candidate-threat concept. Fault injection is not inferred.",
        target="MCU",
        surface="jtag",
        category="reviewed_positive",
        rationale="The JTAG→MCU edge places the MCU on a physical debug path; unauthorized debug access to that MCU is a supported candidate concept.",
        review_basis="Nodes JTAG and MCU and the JTAG→MCU flow exist in the fixture.",
        evidence=["ev_8", "ev_6", "ev_15"],
        knowledge=["physical:jtag_reactivation"],
    ),
    _item(
        "gt_csg_uart_mcu",
        "connected_sensor_gateway",
        "Unauthorized console access to the MCU over UART",
        "Gateway MCU is reachable from UART Console, so console access against the MCU is a supported candidate-threat concept.",
        target="MCU",
        surface="uart",
        category="reviewed_positive",
        rationale="The UART→MCU edge places the MCU on a console path; unauthorized console access is a supported candidate concept.",
        review_basis="Nodes UART and MCU and the UART→MCU flow exist in the fixture.",
        evidence=["ev_9", "ev_6", "ev_16"],
    ),
    _item(
        "gt_csg_spi_sensor",
        "connected_sensor_gateway",
        "Interception of SPI/I2C traffic at the external sensor",
        "The labeled SPI/I2C path reaches External Sensor, so interception on the sensor side of that bus is a supported candidate-threat concept. DMA is not inferred.",
        target="Sensor",
        surface="spi",
        category="reviewed_positive",
        rationale="Handler connects to External Sensor on an SPI/I2C-labeled flow; sensor-side interception is therefore a supported candidate concept.",
        review_basis="The Handler→Sensor SPI/I2C edge and the Sensor node exist in the fixture.",
        evidence=["ev_7", "ev_12"],
        knowledge=["physical:bus_tampering"],
    ),
    _item(
        "gt_csg_fw_update",
        "connected_sensor_gateway",
        "Tampering of firmware images at the update manager",
        "Firmware Update Manager sits on the Cloud→Flash path, so tampering of images at that manager is a supported candidate-threat concept. Missing signature verification is not asserted.",
        target="Update",
        interface="Update__interface",
        surface="firmware",
        category="reviewed_positive",
        rationale="Cloud reaches Firmware Update Manager on a firmware-update flow before Flash; image tampering at the manager is a supported candidate concept.",
        review_basis="Nodes Cloud, Update, and Flash and the connecting firmware-update edges exist in the fixture.",
        evidence=["ev_4", "ev_13", "ev_14"],
        knowledge=["software:boot_cf_sca"],
    ),
    _item(
        "gt_csg_mqtt_spoof",
        "connected_sensor_gateway",
        "Spoofing of the externally reachable MQTT service",
        "An external Cloud talks MQTT to MQTT Service, so identity spoofing of that service is a distinct candidate-threat concept from mere network exposure.",
        target="MQTT",
        interface="MQTT__interface",
        surface="mqtt",
        category="reviewed_positive",
        rationale="The Cloud→MQTT MQTT flow makes spoofing of the reachable MQTT service a supported candidate concept, separate from recording that the service is exposed.",
        review_basis="Cloud, MQTT Service, and the MQTT-labeled edge exist in the fixture.",
        evidence=["ev_1", "ev_2", "ev_10"],
    ),
    _item(
        "gt_csg_jtag_implies_fi",
        "connected_sensor_gateway",
        "Voltage glitch or EMFI implied solely by JTAG",
        "Treating JTAG debug as proof of fault-injection hardware exceeds the architecture. This is a reviewed-negative boundary, not a positive FI concept.",
        target="JTAG",
        interface="JTAG__interface",
        surface="jtag",
        category="reviewed_negative",
        rationale="JTAG→MCU establishes debug access only; voltage-glitch or EMFI equipment is not in the fixture.",
        review_basis="No glitch, EMFI, or test-pad nodes exist beside JTAG and UART.",
        evidence=["ev_8", "ev_15"],
        confidence=0.9,
    ),
    _item(
        "gt_fw_update_mgr",
        "firmware_update",
        "Tampering of firmware at the update manager before flash",
        "Firmware Update Manager receives images from the external server before they reach Flash, so tampering at the manager is a supported candidate-threat concept.",
        target="Upd",
        interface="Upd__interface",
        surface="firmware",
        category="reviewed_positive",
        rationale="External Update Server connects to Firmware Update Manager, which then connects to Firmware Flash; the manager is an in-path tampering candidate concept.",
        review_basis="Nodes Server, Upd, and Flash and both edges exist in the fixture.",
        evidence=["ev_1", "ev_2", "ev_5", "ev_6"],
        knowledge=["software:boot_cf_sca"],
    ),
    _item(
        "gt_fw_verify_failure",
        "firmware_update",
        "Firmware verification failure on the update path",
        "The fixture labels a firmware-update path but does not state that verification or authentication is absent or present. Verification failure is not reviewed as a positive or negative finding.",
        target="Upd",
        interface="Upd__interface",
        surface="firmware",
        framework="unknown",
        category="not_reviewed",
        rationale="Only a Firmware Update label is present; authentication or verification failure is not an architecture-supported reviewed label.",
        review_basis="No authenticity-enabled or authenticity-disabled property is recorded on the update path.",
        evidence=["ev_2", "ev_5"],
        confidence=0.9,
    ),
    _item(
        "gt_dbg_jtag_mcu",
        "debug_interfaces",
        "Unauthorized debug access to the MCU over JTAG",
        "Gateway MCU is the destination of JTAG Debug, so debug-interface abuse against the MCU is a supported candidate-threat concept.",
        target="MCU",
        surface="jtag",
        category="reviewed_positive",
        rationale="JTAG→MCU places the MCU on a physical debug path; unauthorized debug access is a supported candidate concept.",
        review_basis="JTAG, MCU, and the JTAG→MCU edge exist in the fixture.",
        evidence=["ev_1", "ev_3", "ev_4"],
        knowledge=["physical:jtag_reactivation"],
    ),
    _item(
        "gt_dbg_uart_mcu",
        "debug_interfaces",
        "Unauthorized console access to the MCU over UART",
        "Gateway MCU is the destination of UART Console, so console access against the MCU is a supported candidate-threat concept.",
        target="MCU",
        surface="uart",
        category="reviewed_positive",
        rationale="UART→MCU places the MCU on a console path; unauthorized console access is a supported candidate concept.",
        review_basis="UART, MCU, and the UART→MCU edge exist in the fixture.",
        evidence=["ev_2", "ev_3", "ev_5"],
    ),
    _item(
        "gt_periph_sensor",
        "peripheral_gateway",
        "Interception of SPI/I2C traffic at the external sensor",
        "External Sensor originates the SPI/I2C path to the MCU, so sensor-side interception is a supported candidate-threat concept. DMA and cache attacks are not inferred.",
        target="Sensor",
        surface="spi",
        category="reviewed_positive",
        rationale="The Sensor→MCU SPI/I2C flow makes interception at the sensor a supported candidate concept, complementary to MCU-side bus tampering.",
        review_basis="The Sensor node and the SPI/I2C-labeled edge exist in the fixture.",
        evidence=["ev_1", "ev_4"],
        knowledge=["physical:bus_tampering"],
    ),
    _item(
        "gt_priv_eop_consider",
        "privileged_service",
        "Elevation-of-privilege consideration for an externally reachable privileged service",
        "Privileged System Service is reachable from External Client, so elevation-of-privilege is a candidate-threat concept to consider. This does not establish that elevation occurs.",
        target="Priv",
        surface="http",
        category="reviewed_positive",
        rationale="HTTP from External Client to Privileged System Service makes a privilege-boundary elevation consideration a supported candidate concept.",
        review_basis="Nodes Ext and Priv and the HTTP edge exist in the fixture.",
        evidence=["ev_2", "ev_3"],
    ),
    _item(
        "gt_https_automatically_safe",
        "https_service",
        "HTTPS API is automatically safe because TLS is labeled",
        "An HTTPS label records a TLS-named channel; it does not make the reachable API automatically safe or out of scope for candidate-threat review.",
        target="App",
        interface="App__interface",
        surface="https",
        category="reviewed_negative",
        rationale="The HTTPS edge supports an exposure candidate concept; a claim that TLS makes the API automatically safe exceeds the reviewed slice.",
        review_basis="Client, HTTPS API, and the HTTPS edge exist; no exploit-free conclusion is stated.",
        evidence=["ev_2", "ev_4"],
        confidence=0.85,
    ),
)


FROZEN_REVIEWED_THREAT_CONCEPT_IDS: tuple[str, ...] = tuple(item.id for item in REVIEWED_THREAT_CONCEPTS)


TASK_1_66_ITEM_IDS: tuple[str, ...] = (
    "gt_csg_mqtt",
    "gt_csg_firmware",
    "gt_csg_jtag",
    "gt_csg_uart",
    "gt_csg_spi",
    "gt_csg_fi_from_debug",
    "gt_fw_integrity",
    "gt_fw_authenticity",
    "gt_dbg_jtag",
    "gt_dbg_uart",
    "gt_dbg_fi_from_debug",
    "gt_periph_spi",
    "gt_http_exposure",
    "gt_http_definitely_insecure",
    "gt_https_exposure",
    "gt_priv_boundary",
    "gt_unk_auth",
    "gt_unk_encrypt",
    "gt_unk_privilege",
)


def load_ground_truth() -> AIThreatGroundTruthCatalog:
    return AIThreatGroundTruthCatalog(items=list(REVIEWED_THREAT_CONCEPTS))


def items_for_scenario(scenario_id: str) -> list[ReviewedThreatConcept]:
    return [item for item in REVIEWED_THREAT_CONCEPTS if item.scenario_id == scenario_id]


def reviewed_positives(scenario_id: str | None = None) -> list[ReviewedThreatConcept]:
    items = items_for_scenario(scenario_id) if scenario_id else list(REVIEWED_THREAT_CONCEPTS)
    return [item for item in items if item.review_category == "reviewed_positive"]


def architecture_model(scenario_id: str) -> CanonicalModel:
    spec = load_scenario(scenario_id)
    return analyze_project(
        load_architecture_text(spec),
        intended_artifact_name=spec.architecture_file,
        run_ai=False,
    ).analysis


def evidence_ids(model: CanonicalModel) -> set[str]:
    return {item.id for item in model.evidence}


def entity_exists(model: CanonicalModel, entity_id: str) -> bool:
    pools = (
        model.components,
        model.interfaces,
        model.data_flows,
        model.data_stores,
        model.external_entities,
        model.attack_surfaces,
        model.evidence,
    )
    return any(item.id == entity_id for pool in pools for item in pool)


def validate_ground_truth_against_models() -> list[str]:
    errors: list[str] = []
    seen: set[str] = set()
    for item in REVIEWED_THREAT_CONCEPTS:
        if item.id in seen:
            errors.append(f"duplicate id {item.id}")
        seen.add(item.id)
        if item.scenario_id not in SCENARIOS:
            errors.append(f"{item.id}: unknown scenario")
            continue
        model = architecture_model(item.scenario_id)
        known = evidence_ids(model)
        for ref in item.architecture_evidence_refs:
            if ref not in known:
                errors.append(f"{item.id}: missing evidence {ref}")
        if item.target_component_id and not entity_exists(model, item.target_component_id):
            errors.append(f"{item.id}: missing target {item.target_component_id}")
        if item.target_interface_id and not entity_exists(model, item.target_interface_id):
            errors.append(f"{item.id}: missing interface {item.target_interface_id}")
    return errors
