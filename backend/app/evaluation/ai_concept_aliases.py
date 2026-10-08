"""Explicit human-reviewed concept aliases for ground-truth coverage diagnostics.

This is not the strict matcher, not vector similarity, and not confirmed vulnerability
detection. Aliases only rename reviewed_positive concepts already in the
32-item slice.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.ai.schemas import AIThreatProposal
from app.evaluation.ai_ground_truth import REVIEWED_THREAT_CONCEPTS
from app.evaluation.duplicates import tokenize

SCHEMA_VERSION = "ai_concept_alias_v1"
ClaimLevel = Literal["candidate_threat"]
AliasStatus = Literal["reviewed_alias"]

_FI_MARKERS = (
    "fault injection",
    "glitch",
    "emfi",
    "instruction skip",
    "voltage",
    "side-channel",
    "side channel",
)
_VERIFY_MARKERS = ("verification failure", "verify failure", "signature verification absent")
_NETWORK_MARKERS = ("network interception", "mqtt interception", "http interception", "cloud interception")


class ConceptAlias(BaseModel):
    model_config = ConfigDict(extra="forbid")

    alias_id: str = Field(min_length=1)
    canonical_ground_truth_id: str = Field(min_length=1)
    canonical_concept: str = Field(min_length=1)
    aliases: list[str] = Field(min_length=1)
    rationale: str = Field(min_length=1)
    review_basis: str = Field(min_length=1)
    claim_level: ClaimLevel = "candidate_threat"
    status: AliasStatus = "reviewed_alias"

    @model_validator(mode="after")
    def _canonical_exists(self) -> ConceptAlias:
        by_id = {item.id: item for item in REVIEWED_THREAT_CONCEPTS}
        ref = by_id.get(self.canonical_ground_truth_id)
        if ref is None:
            raise ValueError(f"Unknown ground-truth id {self.canonical_ground_truth_id}")
        if ref.review_category != "reviewed_positive":
            raise ValueError(f"{self.canonical_ground_truth_id} is not reviewed_positive")
        return self


def _blob(proposal: AIThreatProposal) -> str:
    return f"{proposal.title} {proposal.description}".lower()


def _title(proposal: AIThreatProposal) -> str:
    return proposal.title.lower()


def _phrase_or_tokens(blob: str, alias: str) -> bool:
    needle = alias.lower().strip()
    if not needle:
        return False
    if needle in blob:
        return True
    needed = tokenize(needle)
    have = tokenize(blob)
    return bool(needed) and needed <= have


def _blocked(blob: str, markers: tuple[str, ...]) -> bool:
    return any(marker in blob for marker in markers)


def alias_concept_matches(proposal: AIThreatProposal, entry: ConceptAlias) -> bool:
    """True iff an explicit reviewed alias phrase/tokens hit. Not a fuzzy matcher."""
    blob = _blob(proposal)
    title = _title(proposal)
    family = entry.alias_id
    if family.startswith("alias_jtag") or family.startswith("alias_dbg_jtag"):
        if _blocked(title, _FI_MARKERS) or "reactivation" in title:
            return False
        if "jtag" not in title and "debug" not in title:
            return False
    if family.startswith("alias_uart") or family.startswith("alias_dbg_uart"):
        if _blocked(title, _FI_MARKERS):
            return False
        if "uart" not in title and "console" not in title and "serial" not in title:
            return False
    if family.startswith("alias_mqtt_spoof"):
        if "spoof" not in blob and "impersonat" not in blob:
            return False
    if family.startswith("alias_mqtt_exposure"):
        if "spoof" in title or "impersonat" in title:
            return False
    if family.startswith("alias_spi"):
        if _blocked(blob, _NETWORK_MARKERS):
            return False
        if "spi" not in blob and "i2c" not in blob and "peripheral" not in blob and "sensor" not in blob:
            return False
    if family.startswith("alias_fw"):
        if _blocked(blob, _VERIFY_MARKERS):
            return False
        if "firmware vulnerability" in blob or "firmware bug" in blob:
            return False
        if any(marker in title for marker in ("denial of service", "information disclosure", "wear-out", "wear out", "buffer overflow")):
            return False
    if family.startswith("alias_http_exposure"):
        if "definitely insecure" in blob or "insecure by protocol" in blob:
            return False
    if family.startswith("alias_https_exposure"):
        if "automatically safe" in blob or "automatically secure" in blob:
            return False
    if family.startswith("alias_priv"):
        if "unauthorized access" in title and "privilege" not in blob and "elevat" not in blob:
            return False
    return any(_phrase_or_tokens(blob, alias) for alias in entry.aliases)


def aliases_for_ground_truth(gt_id: str) -> list[ConceptAlias]:
    return [item for item in CONCEPT_ALIASES if item.canonical_ground_truth_id == gt_id]


def _alias(
    alias_id: str,
    gt_id: str,
    concept: str,
    aliases: list[str],
    rationale: str,
    review_basis: str,
) -> ConceptAlias:
    return ConceptAlias(
        alias_id=alias_id,
        canonical_ground_truth_id=gt_id,
        canonical_concept=concept,
        aliases=aliases,
        rationale=rationale,
        review_basis=review_basis,
    )


_JTAG_MCU = [
    "jtag access",
    "debug access",
    "debug interface access",
    "unauthorized debug access",
    "debugger access",
    "via jtag",
    "over jtag",
    "jtag interface",
]
_UART_MCU = [
    "uart console access",
    "serial console access",
    "debug console access",
    "console access",
    "via uart",
    "over uart",
    "uart console",
]
_SPI = [
    "peripheral interception",
    "bus interception",
    "peripheral-bus tampering",
    "spi/i2c interception",
    "sensor communication interception",
    "spi/i2c",
]
_FW = [
    "firmware tampering",
    "firmware modification",
    "firmware integrity attack",
    "update integrity attack",
    "malicious firmware update",
    "firmware flash integrity",
    "firmware update",
]


CONCEPT_ALIASES: tuple[ConceptAlias, ...] = (
    _alias(
        "alias_jtag_mcu_csg",
        "gt_csg_jtag_mcu",
        "Unauthorized debug access to the MCU over JTAG",
        _JTAG_MCU,
        "Wording variants of MCU-directed JTAG debug access. Fault injection is a different concept.",
        "Reviewed positive gt_csg_jtag_mcu; JTAG→MCU is in the gateway fixture.",
    ),
    _alias(
        "alias_jtag_if_csg",
        "gt_csg_jtag",
        "JTAG physical debug interface reaches the MCU",
        ["jtag access", "jtag debug", "jtag interface"],
        "Interface-side JTAG exposure wording. Does not include FI implied by JTAG.",
        "Reviewed positive gt_csg_jtag with target JTAG.",
    ),
    _alias(
        "alias_jtag_mcu_dbg",
        "gt_dbg_jtag_mcu",
        "Unauthorized debug access to the MCU over JTAG",
        _JTAG_MCU,
        "Same MCU-over-JTAG concept on the debug_interfaces fixture.",
        "Reviewed positive gt_dbg_jtag_mcu.",
    ),
    _alias(
        "alias_jtag_if_dbg",
        "gt_dbg_jtag",
        "JTAG debug exposure to the MCU",
        ["jtag access", "jtag debug", "jtag interface"],
        "Interface-side JTAG exposure on debug_interfaces.",
        "Reviewed positive gt_dbg_jtag with target JTAG.",
    ),
    _alias(
        "alias_uart_mcu_csg",
        "gt_csg_uart_mcu",
        "Unauthorized console access to the MCU over UART",
        _UART_MCU,
        "MCU-directed UART console access. Generic remote access is not UART. FI on UART is not this concept.",
        "Reviewed positive gt_csg_uart_mcu.",
    ),
    _alias(
        "alias_uart_if_csg",
        "gt_csg_uart",
        "UART physical console reaches the MCU",
        ["uart console", "uart access", "serial console"],
        "Interface-side UART exposure wording.",
        "Reviewed positive gt_csg_uart with target UART.",
    ),
    _alias(
        "alias_uart_mcu_dbg",
        "gt_dbg_uart_mcu",
        "Unauthorized console access to the MCU over UART",
        _UART_MCU,
        "MCU-over-UART console access on debug_interfaces.",
        "Reviewed positive gt_dbg_uart_mcu.",
    ),
    _alias(
        "alias_uart_if_dbg",
        "gt_dbg_uart",
        "UART console exposure to the MCU",
        ["uart console", "uart access", "serial console"],
        "Interface-side UART exposure on debug_interfaces.",
        "Reviewed positive gt_dbg_uart with target UART.",
    ),
    _alias(
        "alias_spi_handler_csg",
        "gt_csg_spi",
        "SPI/I2C sensor bus path between handler and external sensor",
        _SPI,
        "Bus tampering/interception on the labeled SPI/I2C path. Not generic network interception.",
        "Reviewed positive gt_csg_spi.",
    ),
    _alias(
        "alias_spi_sensor_csg",
        "gt_csg_spi_sensor",
        "Interception of SPI/I2C traffic at the external sensor",
        ["sensor communication interception", "spi/i2c interception", "sensor-side interception"],
        "Sensor-side SPI/I2C interception, distinct from handler-side bus tampering.",
        "Reviewed positive gt_csg_spi_sensor.",
    ),
    _alias(
        "alias_spi_periph",
        "gt_periph_spi",
        "SPI/I2C peripheral bus tampering or interception",
        _SPI,
        "Peripheral-gateway SPI/I2C bus concept.",
        "Reviewed positive gt_periph_spi.",
    ),
    _alias(
        "alias_fw_flash_csg",
        "gt_csg_firmware",
        "Firmware update path can affect firmware flash integrity",
        _FW,
        "Firmware storage integrity on the gateway update path. Not firmware-bug or verification-failure labels.",
        "Reviewed positive gt_csg_firmware.",
    ),
    _alias(
        "alias_fw_mgr_csg",
        "gt_csg_fw_update",
        "Tampering of firmware images at the update manager",
        ["firmware tampering", "firmware modification", "malicious firmware update", "update manager"],
        "Image tampering at the manager, not missing-verification claims.",
        "Reviewed positive gt_csg_fw_update.",
    ),
    _alias(
        "alias_fw_flash",
        "gt_fw_integrity",
        "Firmware update mechanism can affect firmware storage integrity",
        _FW,
        "Firmware-update scenario flash integrity.",
        "Reviewed positive gt_fw_integrity.",
    ),
    _alias(
        "alias_fw_mgr",
        "gt_fw_update_mgr",
        "Tampering of firmware at the update manager before flash",
        ["firmware tampering", "firmware modification", "update integrity", "update manager"],
        "Update-manager tampering on firmware_update. Not gt_fw_verify_failure.",
        "Reviewed positive gt_fw_update_mgr.",
    ),
    _alias(
        "alias_mqtt_exposure",
        "gt_csg_mqtt",
        "MQTT network service exposure to an external cloud",
        ["mqtt exposure", "mqtt network service", "externally connected mqtt", "mqtt service exposure"],
        "MQTT reachability/exposure. Spoofing is a separate reviewed concept.",
        "Reviewed positive gt_csg_mqtt.",
    ),
    _alias(
        "alias_mqtt_spoof",
        "gt_csg_mqtt_spoof",
        "Spoofing of the externally reachable MQTT service",
        ["mqtt spoofing", "spoofing of the mqtt", "identity spoofing", "mqtt impersonation"],
        "MQTT identity spoofing, kept distinct from mere exposure.",
        "Reviewed positive gt_csg_mqtt_spoof.",
    ),
    _alias(
        "alias_priv_boundary",
        "gt_priv_boundary",
        "Externally reachable privileged service trust boundary",
        ["privilege-boundary", "privileged-service abuse", "privileged service trust"],
        "Privilege-boundary consideration. Generic unauthorized access is not this concept.",
        "Reviewed positive gt_priv_boundary.",
    ),
    _alias(
        "alias_priv_eop",
        "gt_priv_eop_consider",
        "Elevation-of-privilege consideration for an externally reachable privileged service",
        ["privilege escalation", "elevation of privilege", "privilege-boundary violation"],
        "EoP consideration on the privileged-service fixture, not a confirmed exploit.",
        "Reviewed positive gt_priv_eop_consider.",
    ),
    _alias(
        "alias_http_exposure",
        "gt_http_exposure",
        "HTTP network service exposure",
        ["http exposure", "http network service", "http service exposure"],
        "HTTP reachability. Not HTTP is definitely insecure.",
        "Reviewed positive gt_http_exposure.",
    ),
    _alias(
        "alias_https_exposure",
        "gt_https_exposure",
        "HTTPS network service exposure",
        ["https exposure", "https network service", "https api exposure"],
        "HTTPS reachability. Not HTTPS is automatically safe.",
        "Reviewed positive gt_https_exposure.",
    ),
)
