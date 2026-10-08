"""Explicit reviewed TROPIC record applicability labels.

PID overlap ≠ record applicability. Record applicability ≠ vulnerability.
TROPIC TID ≠ confirmed threat. Retrieval relevance ≠ LLM quality.

This table is a small reviewed evaluation set, not complete embedded-security
ground truth. Labels are not inferred from PID membership.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

Relevance = Literal["direct", "conditional", "not_relevant", "not_reviewed"]
ReviewStatus = Literal["reviewed", "not_evaluated"]


class ReviewedTropicReference(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scenario_id: str = Field(min_length=1)
    architecture_concept: str = Field(min_length=1)
    expected_record_ids: list[str] = Field(min_length=1)
    expected_pid_ids: list[str] = Field(default_factory=list)
    expected_tid_ids: list[str] = Field(default_factory=list)
    relevance: Relevance
    rationale: str = Field(min_length=1)
    review_status: ReviewStatus = "reviewed"


def _row(
    scenario_id: str,
    concept: str,
    record_id: str,
    relevance: Relevance,
    rationale: str,
    pids: tuple[str, ...] = (),
    tids: tuple[str, ...] = (),
) -> ReviewedTropicReference:
    return ReviewedTropicReference(
        scenario_id=scenario_id,
        architecture_concept=concept,
        expected_record_ids=[record_id],
        expected_pid_ids=list(pids),
        expected_tid_ids=list(tids),
        relevance=relevance,
        rationale=rationale,
        review_status="reviewed",
    )


REVIEWED_TROPIC_REFERENCES: tuple[ReviewedTropicReference, ...] = (
    # --- connected_sensor_gateway ---
    _row(
        "connected_sensor_gateway",
        "JTAG",
        "physical:jtag_reactivation",
        "direct",
        "AD is JTAG reactivation on a debug interface; the architecture has an explicit JTAG debug port.",
        ("PID-15",),
    ),
    _row(
        "connected_sensor_gateway",
        "SPI/I2C",
        "physical:bus_tampering",
        "direct",
        "AD is bus transaction injection on Bus Interface; the architecture has an SPI/I2C sensor path.",
        ("PID-13",),
    ),
    _row(
        "connected_sensor_gateway",
        "Firmware Update",
        "software:boot_cf_sca",
        "direct",
        "AD is secure-bootloader control-flow SCA; the architecture has a firmware update manager and flash.",
        ("PID-21",),
    ),
    _row(
        "connected_sensor_gateway",
        "Firmware Update",
        "software:code_exe",
        "direct",
        "AD is arbitrary code execution with bootloader/firmware integrity mitigations; firmware update and flash exist.",
        ("PID-21",),
    ),
    _row(
        "connected_sensor_gateway",
        "JTAG",
        "physical:fi_dbg",
        "conditional",
        "AD enables a debug interface via fault injection on MCU/firmware/debug surfaces. JTAG/UART exist, but FI is an extra attacker assumption.",
        ("PID-15",),
    ),
    _row(
        "connected_sensor_gateway",
        "JTAG",
        "physical:attack_15",
        "conditional",
        "AD uses IC test pads for privileged access on Debug Interface. Architecture has JTAG/UART, not documented test pads.",
        ("PID-15",),
    ),
    _row(
        "connected_sensor_gateway",
        "Firmware Update",
        "software:buff_overflow_fi",
        "conditional",
        "AD is buffer overflow after fault injection on bootloader and debug surfaces. Firmware/debug exist; FI is extra.",
        ("PID-21", "PID-15"),
    ),
    _row(
        "connected_sensor_gateway",
        "SPI/I2C",
        "fido:sca_i2c",
        "not_relevant",
        "AD is NitroKey FIDO MCU–secure-element I2C credential/debug firmware manipulation, not the architecture's sensor SPI/I2C path.",
        ("PID-13", "PID-15"),
    ),
    _row(
        "connected_sensor_gateway",
        "JTAG",
        "fido:sca_deb",
        "not_relevant",
        "AD is NitroKey flash read-out protection bypass. Shared PID-15 only; FIDO/NitroKey/STM32 product context is not in the architecture.",
        ("PID-15",),
    ),
    _row(
        "connected_sensor_gateway",
        "JTAG",
        "fido:sca_sk_fi",
        "not_relevant",
        "AD is SoloKey master-key extraction via fault injection. Product-specific FIDO authenticator, not the gateway MCU/JTAG.",
        ("PID-15",),
    ),
    _row(
        "connected_sensor_gateway",
        "JTAG",
        "fido:sca_sk_microecc",
        "not_relevant",
        "AD is SoloKey ECC timing extraction tagged with Debug Interface. No SoloKey/ECC authenticator in the architecture.",
        ("PID-15",),
    ),
    _row(
        "connected_sensor_gateway",
        "SPI/I2C",
        "software:bus_contention",
        "not_relevant",
        "AD is shared-memory bus contention, including DMA as an attacker. Architecture SPI/I2C is a sensor bus; DMA is absent.",
        ("PID-13",),
    ),
    # --- firmware_update ---
    _row(
        "firmware_update",
        "Firmware Update",
        "software:fw_verif_skip",
        "direct",
        "AD is firmware verification skip on bootloader execution; the scenario is a firmware update path to flash.",
        ("PID-21",),
    ),
    _row(
        "firmware_update",
        "Firmware Update",
        "software:boot_cf_sca",
        "direct",
        "AD is bootloader control-flow SCA on the firmware update/bootloader surface.",
        ("PID-21",),
    ),
    _row(
        "firmware_update",
        "Firmware Update",
        "software:code_exe",
        "direct",
        "AD is arbitrary code execution with firmware integrity/secure-boot mitigations.",
        ("PID-21",),
    ),
    _row(
        "firmware_update",
        "Firmware Update",
        "software:timing_info",
        "conditional",
        "AD is timing/SCA profiling of a bootloader. Firmware/bootloader exist; SCA profiling is an extra assumption.",
        ("PID-21",),
    ),
    _row(
        "firmware_update",
        "Firmware Update",
        "software:buff_overflow_fi",
        "conditional",
        "AD requires fault injection and a debug interface. Firmware exists; this scenario has no JTAG/UART.",
        ("PID-21", "PID-15"),
    ),
    _row(
        "firmware_update",
        "Firmware Update",
        "fido:sk_down",
        "conditional",
        "Firmware downgrade/rollback is a firmware-update class, but the AD is SoloKey-specific unordered chunk upload.",
        ("PID-27",),
    ),
    _row(
        "firmware_update",
        "Firmware Update",
        "physical:fi_dbg",
        "not_relevant",
        "AD enables a debug interface via fault injection. This architecture has no JTAG/UART debug ports.",
        ("PID-15",),
    ),
    _row(
        "firmware_update",
        "Firmware Update",
        "fido:sca_deb",
        "not_relevant",
        "NitroKey flash read-out AD retrieved via firmware/debug labels; FIDO authenticator is not in the architecture.",
        ("PID-15",),
    ),
    _row(
        "firmware_update",
        "Firmware Update",
        "fido:sca_i2c",
        "not_relevant",
        "NitroKey I2C/debug firmware manipulation; this scenario has no I2C sensor or FIDO SE bus.",
        ("PID-13",),
    ),
    # --- debug_interfaces ---
    _row(
        "debug_interfaces",
        "JTAG",
        "physical:jtag_reactivation",
        "direct",
        "AD is JTAG reactivation; architecture is JTAG and UART on an MCU.",
        ("PID-15",),
    ),
    _row(
        "debug_interfaces",
        "JTAG",
        "physical:fi_dbg",
        "conditional",
        "AD enables debug via fault injection. Debug ports exist; FI is extra.",
        ("PID-15",),
    ),
    _row(
        "debug_interfaces",
        "UART",
        "physical:attack_15",
        "conditional",
        "AD is test-pad privileged access on Debug Interface, not specifically JTAG/UART console.",
        ("PID-15",),
    ),
    _row(
        "debug_interfaces",
        "JTAG",
        "software:buff_overflow_fi",
        "conditional",
        "AD combines bootloader FI with debug interface. Debug exists; no firmware-update component in this scenario.",
        ("PID-15", "PID-21"),
    ),
    _row(
        "debug_interfaces",
        "JTAG",
        "fido:sca_deb",
        "not_relevant",
        "NitroKey flash read-out; only Debug Interface/PID-15 overlap.",
        ("PID-15",),
    ),
    _row(
        "debug_interfaces",
        "JTAG",
        "fido:sca_i2c",
        "not_relevant",
        "FIDO I2C/SE AD; this architecture has no I2C.",
        ("PID-15", "PID-13"),
    ),
    _row(
        "debug_interfaces",
        "JTAG",
        "fido:sca_sk_fi",
        "not_relevant",
        "SoloKey fault-injection key extraction, not generic JTAG/UART.",
        ("PID-15",),
    ),
    _row(
        "debug_interfaces",
        "JTAG",
        "fido:sca_sk_microecc",
        "not_relevant",
        "SoloKey ECC timing AD tagged with Debug Interface; no authenticator in the architecture.",
        ("PID-15",),
    ),
    # --- peripheral_gateway ---
    _row(
        "peripheral_gateway",
        "SPI/I2C",
        "physical:bus_tampering",
        "direct",
        "AD is bus transaction injection; architecture has SPI/I2C from sensor to MCU.",
        ("PID-13",),
    ),
    _row(
        "peripheral_gateway",
        "SPI/I2C",
        "fido:sca_i2c",
        "not_relevant",
        "NitroKey FIDO MCU–SE I2C/debug AD, not the sensor SPI/I2C path.",
        ("PID-13", "PID-15"),
    ),
    _row(
        "peripheral_gateway",
        "SPI/I2C",
        "software:bus_contention",
        "not_relevant",
        "Shared-memory/DMA bus contention. Architecture has no DMA; SPI/I2C is a peripheral sensor bus.",
        ("PID-13",),
    ),
)


def references_for_scenario(scenario_id: str) -> list[ReviewedTropicReference]:
    return [item for item in REVIEWED_TROPIC_REFERENCES if item.scenario_id == scenario_id]


def reference_for(scenario_id: str, record_id: str) -> ReviewedTropicReference | None:
    for item in REVIEWED_TROPIC_REFERENCES:
        if item.scenario_id == scenario_id and record_id in item.expected_record_ids:
            return item
    return None


def expected_record_ids(scenario_id: str, relevance: Relevance) -> list[str]:
    ids: list[str] = []
    for item in references_for_scenario(scenario_id):
        if item.relevance == relevance and item.review_status == "reviewed":
            ids.extend(item.expected_record_ids)
    return list(dict.fromkeys(ids))


def expected_pid_ids(scenario_id: str, relevance: Relevance) -> list[str]:
    pids: list[str] = []
    for item in references_for_scenario(scenario_id):
        if item.relevance == relevance and item.review_status == "reviewed":
            pids.extend(item.expected_pid_ids)
    return sorted(dict.fromkeys(pids))
