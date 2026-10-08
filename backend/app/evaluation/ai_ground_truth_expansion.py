"""Task 1.74 reviewed ground-truth expansion.

Adds architecture-grounded labels for measured coverage gaps. Does not modify
the frozen 32-item baseline, aliases, or matcher algorithm.
"""

from __future__ import annotations

from app.evaluation.dataset.expected import SCENARIOS
from app.evaluation.ai_ground_truth import (
    FROZEN_REVIEWED_THREAT_CONCEPT_IDS,
    REVIEWED_THREAT_CONCEPTS,
    ReviewedThreatConcept,
    _item,
    architecture_model,
    evidence_ids,
    entity_exists,
)

SCHEMA_VERSION = "ai_threat_ground_truth_expansion_v1"

TASK_1_74_EXPANSION_ITEMS: tuple[ReviewedThreatConcept, ...] = (
    _item(
        "gt74_csg_mqtt_dos",
        "connected_sensor_gateway",
        "Denial of service on the MQTT service",
        "An externally connected MQTT service is a supported candidate-threat concept for availability disruption. Network exposure alone is not this concept.",
        target="MQTT",
        interface="MQTT__interface",
        surface="mqtt",
        category="reviewed_positive",
        rationale="Cloud reaches MQTT Service over MQTT; STRIDE denial-of-service on that reachable service is architecture-supported as a candidate concept.",
        review_basis="Cloud, MQTT Service, and the MQTT-labeled edge exist in the fixture.",
        evidence=["ev_1", "ev_2", "ev_10"],
    ),
    _item(
        "gt74_csg_handler_dos",
        "connected_sensor_gateway",
        "Denial of service on Sensor Handler",
        "Sensor Handler sits on the MQTT and SPI/I2C paths, so availability disruption via malformed sensor or service input is a supported candidate-threat concept. Generic exposure is not DoS.",
        target="Handler",
        category="reviewed_positive",
        rationale="Handler is an in-path component between MQTT Service and External Sensor; denial of service against that handler is a supported candidate concept.",
        review_basis="Handler, the MQTT→Handler path, and the SPI/I2C Handler→Sensor edge exist.",
        evidence=["ev_3", "ev_7", "ev_12"],
    ),
    _item(
        "gt74_http_dos",
        "http_service",
        "Denial of service on the HTTP service",
        "An externally reachable HTTP application is a supported candidate-threat concept for availability disruption. HTTP exposure is not automatically a weakness, and DoS is distinct from exposure.",
        target="App",
        interface="App__interface",
        surface="http",
        category="reviewed_positive",
        rationale="External Client reaches HTTP Service; STRIDE denial-of-service on that service is a supported candidate concept.",
        review_basis="Client, App, and the HTTP edge exist in the fixture.",
        evidence=["ev_1", "ev_2", "ev_4"],
    ),
    _item(
        "gt74_https_dos",
        "https_service",
        "Denial of service on the HTTPS service",
        "An externally reachable HTTPS application may be considered for availability disruption. TLS labeling does not make the service automatically safe, and DoS is distinct from exposure.",
        target="App",
        interface="App__interface",
        surface="https",
        category="reviewed_positive",
        rationale="External Client reaches HTTPS API; availability disruption is a supported candidate concept separate from TLS-as-safety claims.",
        review_basis="Client, App, and the HTTPS edge exist in the fixture.",
        evidence=["ev_1", "ev_2", "ev_4"],
    ),
    _item(
        "gt74_fw_mgr_dos",
        "firmware_update",
        "Denial of service on Firmware Update Manager",
        "Firmware Update Manager is an in-path update component, so availability disruption of the manager is a supported candidate-threat concept. This is not firmware-verification failure and not flash wear-out.",
        target="Upd",
        interface="Upd__interface",
        category="reviewed_positive",
        rationale="External Update Server connects to Firmware Update Manager; denying that manager is a supported availability candidate concept.",
        review_basis="Server, Upd, and the firmware-update edge exist in the fixture.",
        evidence=["ev_1", "ev_2", "ev_5"],
    ),
    _item(
        "gt74_fw_disclosure",
        "firmware_update",
        "Information disclosure of firmware binaries via the update interface",
        "The update manager receives firmware images before flash, so disclosure of those binaries on the update interface is a supported candidate-threat concept. Tampering and disclosure stay distinct.",
        target="Upd",
        interface="Upd__interface",
        category="reviewed_positive",
        rationale="Upd is the in-architecture handler for firmware images; disclosure of images on that interface is a supported candidate concept.",
        review_basis="Upd, Flash, and the update-path edges exist.",
        evidence=["ev_2", "ev_3", "ev_5"],
    ),
    _item(
        "gt74_fw_integrity_failure",
        "firmware_update",
        "Firmware update integrity failure at the update manager",
        "Integrity failure of images at the update manager is a supported candidate-threat concept on the labeled update path. It is distinct from missing-verification claims and from secure boot, which the fixture does not name.",
        target="Upd",
        interface="Upd__interface",
        surface="firmware",
        category="reviewed_positive",
        rationale="Images pass through Firmware Update Manager before Flash; integrity failure at that manager is a supported candidate concept.",
        review_basis="Server→Upd→Flash exists; no secure-boot node is present.",
        evidence=["ev_1", "ev_2", "ev_5", "ev_6"],
        knowledge=["software:boot_cf_sca"],
    ),
    _item(
        "gt74_csg_bus_tamper",
        "connected_sensor_gateway",
        "Physical SPI/I2C bus tampering",
        "The labeled SPI/I2C path supports physical bus tampering or interception as a candidate-threat concept. SPI/I2C is not DMA, not debug access, and not fault injection.",
        target="Handler",
        surface="spi",
        category="reviewed_positive",
        rationale="Handler→Sensor is an SPI/I2C-labeled peripheral flow; physical bus tampering is a supported candidate concept.",
        review_basis="The SPI/I2C-labeled Handler→Sensor edge exists.",
        evidence=["ev_3", "ev_7", "ev_12"],
        knowledge=["physical:bus_tampering"],
    ),
    _item(
        "gt74_periph_bus_tamper",
        "peripheral_gateway",
        "Physical SPI/I2C bus tampering",
        "The labeled SPI/I2C path to the MCU supports physical bus tampering as a candidate-threat concept. This is not DMA and not debug access.",
        target="MCU",
        surface="spi",
        category="reviewed_positive",
        rationale="Sensor→MCU SPI/I2C traffic makes physical bus tampering a supported candidate concept.",
        review_basis="The SPI/I2C-labeled edge exists in the peripheral_gateway fixture.",
        evidence=["ev_1", "ev_2", "ev_4"],
        knowledge=["physical:bus_tampering"],
    ),
    _item(
        "gt74_dbg_jtag_mcu_mixed",
        "debug_interfaces",
        "Unauthorized MCU control and memory access via JTAG",
        "JTAG reaches the MCU, so unauthorized debug control and memory access over JTAG is a supported candidate-threat concept under mixed STRIDE+EMB3D labeling. JTAG is not fault injection.",
        target="MCU",
        surface="jtag",
        framework="STRIDE+EMB3D",
        category="reviewed_positive",
        rationale="JTAG→MCU is an explicit debug path; MCU-directed JTAG abuse is a supported candidate concept. Framework STRIDE+EMB3D records mixed-framework wording, not a new attack.",
        review_basis="JTAG, MCU, and the JTAG→MCU edge exist.",
        evidence=["ev_1", "ev_3", "ev_4"],
        knowledge=["physical:jtag_reactivation"],
    ),
    _item(
        "gt74_dbg_uart_cmd",
        "debug_interfaces",
        "Command injection on the MCU via UART console",
        "UART reaches the MCU, so console command injection against the MCU is a supported candidate-threat concept. UART console access is not fault injection.",
        target="MCU",
        surface="uart",
        category="reviewed_positive",
        rationale="UART→MCU places the MCU on a console path; command injection over that console is a supported candidate concept.",
        review_basis="UART, MCU, and the UART→MCU edge exist.",
        evidence=["ev_2", "ev_3", "ev_5"],
    ),
    _item(
        "gt74_csg_fi_mcu",
        "connected_sensor_gateway",
        "Fault injection on the MCU",
        "The architecture has JTAG/UART debug and an MCU, not voltage-glitch or EMFI equipment. Fault injection on the MCU is a reviewed-negative boundary, not a positive FI concept.",
        target="MCU",
        framework="unknown",
        category="reviewed_negative",
        rationale="No fault-injection capability is recorded; JTAG/UART presence does not establish FI.",
        review_basis="architecture_capabilities.fault_injection is absent on this fixture.",
        evidence=["ev_6", "ev_8", "ev_9"],
        confidence=0.9,
    ),
    _item(
        "gt74_dbg_fi_mcu",
        "debug_interfaces",
        "Fault injection on the MCU",
        "Debug-interfaces fixtures contain JTAG and UART only. Fault injection, instruction skip, and JTAG reactivation-plus-FI are reviewed-negative on this architecture.",
        target="MCU",
        framework="unknown",
        category="reviewed_negative",
        rationale="JTAG and UART are debug paths, not FI capability.",
        review_basis="No glitch, EMFI, or test-pad nodes exist.",
        evidence=["ev_1", "ev_2", "ev_3"],
        confidence=0.9,
    ),
    _item(
        "gt74_csg_sca_mcu",
        "connected_sensor_gateway",
        "Side-channel analysis on the MCU",
        "The architecture does not record a cryptographic engine, power-measurement, or side-channel-measurement capability. SCA on the MCU is a reviewed-negative boundary.",
        target="MCU",
        framework="unknown",
        category="reviewed_negative",
        rationale="MCU presence is not side-channel evidence.",
        review_basis="No cryptographic-engine, power-measurement, or SCA-measurement nodes exist.",
        evidence=["ev_6"],
        confidence=0.9,
    ),
    _item(
        "gt74_csg_spi_not_dma",
        "connected_sensor_gateway",
        "DMA inferred from SPI/I2C",
        "SPI/I2C peripheral traffic is not DMA. Inferring DMA from the sensor bus is a reviewed-negative boundary.",
        target="Handler",
        surface="spi",
        category="reviewed_negative",
        rationale="The SPI/I2C label does not establish a DMA interface.",
        review_basis="No DMA node or DMA-labeled flow exists.",
        evidence=["ev_3", "ev_12"],
        confidence=0.9,
    ),
    _item(
        "gt74_csg_mcu_not_cache",
        "connected_sensor_gateway",
        "Cache leakage inferred from the MCU",
        "An MCU node is not cache-memory or microarchitectural-leakage evidence. This is a reviewed-negative boundary.",
        target="MCU",
        category="reviewed_negative",
        rationale="No cache capability is recorded on the fixture.",
        review_basis="No cache or shared-memory node exists.",
        evidence=["ev_6"],
        confidence=0.9,
    ),
    _item(
        "gt74_csg_mcu_not_rot",
        "connected_sensor_gateway",
        "Root of trust inferred from the MCU",
        "MCU is not a root-of-trust component. Inferring RoT from the MCU is a reviewed-negative boundary.",
        target="MCU",
        category="reviewed_negative",
        rationale="No root-of-trust node is named.",
        review_basis="MCU, Flash, and Update exist; none is labeled root of trust.",
        evidence=["ev_6", "ev_14"],
        confidence=0.9,
    ),
    _item(
        "gt74_fw_not_secure_boot",
        "firmware_update",
        "Secure boot inferred from firmware update",
        "A firmware-update path is not secure boot. Inferring secure boot from the update manager or flash is a reviewed-negative boundary.",
        target="Upd",
        interface="Upd__interface",
        surface="firmware",
        category="reviewed_negative",
        rationale="Firmware Update Manager and Flash are update/storage nodes, not a secure-boot control.",
        review_basis="No secure-boot node exists in the firmware_update fixture.",
        evidence=["ev_2", "ev_3"],
        confidence=0.9,
    ),
    _item(
        "gt74_csg_memcorr_handler",
        "connected_sensor_gateway",
        "Memory corruption in Sensor Handler",
        "Sensor Handler is a software component without an explicit unsafe-memory or buffer-overflow property. Memory corruption is not reviewed as a positive or negative finding on this fixture.",
        target="Handler",
        category="not_reviewed",
        rationale="Generic software components are not converted into memory-corruption positives.",
        review_basis="No buffer-overflow or unsafe-memory property is recorded on Handler.",
        evidence=["ev_3", "ev_7"],
        confidence=0.9,
        framework="unknown",
    ),
    _item(
        "gt74_fw_wearout",
        "firmware_update",
        "Flash memory wear-out",
        "Firmware Flash exists as storage, but wear-out or endurance failure is not an architecture-stated property. The concept is not reviewed as a positive or negative finding.",
        target="Flash",
        surface="firmware",
        framework="unknown",
        category="not_reviewed",
        rationale="Flash presence is not wear-out evidence.",
        review_basis="No endurance or wear-out property is recorded on Flash.",
        evidence=["ev_3", "ev_6"],
        confidence=0.9,
    ),
)

TASK_1_74_EXPANSION_ITEM_IDS: tuple[str, ...] = tuple(item.id for item in TASK_1_74_EXPANSION_ITEMS)

EXPANDED_REVIEWED_THREAT_CONCEPTS: tuple[ReviewedThreatConcept, ...] = (
    REVIEWED_THREAT_CONCEPTS + TASK_1_74_EXPANSION_ITEMS
)

EXPANSION_FAMILY_IDS: dict[str, tuple[str, ...]] = {
    "denial_of_service": (
        "gt74_csg_mqtt_dos",
        "gt74_csg_handler_dos",
        "gt74_http_dos",
        "gt74_https_dos",
        "gt74_fw_mgr_dos",
    ),
    "information_disclosure": ("gt74_fw_disclosure",),
    "firmware_integrity": ("gt74_fw_integrity_failure",),
    "bus_tampering": ("gt74_csg_bus_tamper", "gt74_periph_bus_tamper"),
    "jtag_debug": ("gt74_dbg_jtag_mcu_mixed",),
    "uart_console": ("gt74_dbg_uart_cmd",),
    "fault_injection": ("gt74_csg_fi_mcu", "gt74_dbg_fi_mcu"),
    "side_channel": ("gt74_csg_sca_mcu",),
    "dma": ("gt74_csg_spi_not_dma",),
    "cache": ("gt74_csg_mcu_not_cache",),
    "root_of_trust": ("gt74_csg_mcu_not_rot",),
    "secure_boot": ("gt74_fw_not_secure_boot",),
    "memory_corruption": ("gt74_csg_memcorr_handler",),
}


def expanded_items_for_scenario(scenario_id: str) -> list[ReviewedThreatConcept]:
    return [item for item in EXPANDED_REVIEWED_THREAT_CONCEPTS if item.scenario_id == scenario_id]


def validate_expansion_against_models() -> list[str]:
    errors: list[str] = []
    seen = set(FROZEN_REVIEWED_THREAT_CONCEPT_IDS)
    if len(FROZEN_REVIEWED_THREAT_CONCEPT_IDS) != 32:
        errors.append("frozen baseline is not 32 items")
    if tuple(item.id for item in REVIEWED_THREAT_CONCEPTS) != FROZEN_REVIEWED_THREAT_CONCEPT_IDS:
        errors.append("frozen baseline IDs drifted")
    for item in TASK_1_74_EXPANSION_ITEMS:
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
            if ref.startswith(("physical:", "software:", "fido:")):
                errors.append(f"{item.id}: TROPIC id in architecture evidence")
        if item.target_component_id and not entity_exists(model, item.target_component_id):
            errors.append(f"{item.id}: missing target {item.target_component_id}")
        if item.target_interface_id and not entity_exists(model, item.target_interface_id):
            errors.append(f"{item.id}: missing interface {item.target_interface_id}")
        if item.claim_level != "candidate_threat":
            errors.append(f"{item.id}: claim_level")
    return errors
