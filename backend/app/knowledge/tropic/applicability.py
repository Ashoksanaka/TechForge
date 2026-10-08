"""Architecture-grounded applicability for already-retrieved TROPIC candidates.

Candidate retrieval is unchanged. PID overlap ≠ direct applicability.
A TROPIC record ≠ an applicable vulnerability.
DMA in record attack text ≠ DMA in the architecture.
UNKNOWN security properties are not treated as disabled or absent.
"""

from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from app.knowledge.tropic.dictionaries import label_key
from app.knowledge.tropic.overlay import TropicKnowledgeIndex, load_tropic_overlay
from app.knowledge.tropic.retrieve import TropicKnowledgeContext, TropicKnowledgeHit

ApplicabilityClassification = Literal["direct", "conditional", "not_relevant", "unresolved"]
CONCEPT_SCHEMA = "tropic_concept_compat_v1"

_DMA_RE = re.compile(r"\bdma\b", re.IGNORECASE)
_FI_VECTOR_MARKERS = ("fault injection", "fault attack", "voltage glitching", "clock glitching", "laser")
_PRODUCT_TAG_MARKERS = ("solokey", "nitrokey", "fido", "u2f")
_FIRMWARE_SURFACES = frozenset(
    {
        "bootloader",
        "bootloader execution",
        "firmware",
        "fw",
        "fw upgrade",
        "firmware rot",
        "firmware verification",
    }
)
_NVM_SURFACES = frozenset({"non-volatile memory", "nonvolatile memory", "nvm", "memory", "flash"})
_CACHE_SURFACES = frozenset({"cache memory", "cache"})
_CRYPTO_SURFACES = frozenset({"cryptographic operation", "crypto", "cryptographic engine"})
_BUS_SURFACES = frozenset({"bus interface", "bus"})
_DEBUG_SURFACES = frozenset({"debug interface"})
_CAPABILITY_NAMES = (
    "jtag",
    "uart",
    "spi",
    "i2c",
    "debug",
    "peripheral_bus",
    "firmware",
    "firmware_update",
    "bootloader",
    "firmware_storage",
    "nonvolatile_memory",
    "memory",
    "dma",
    "cryptographic_engine",
    "cache",
    "fault_injection",
    "voltage_glitch",
    "physical_debug",
    "test_pad",
    "physical_access",
    "power_measurement",
    "side_channel_measurement",
    "secure_boot",
    "root_of_trust",
    "fido_authenticator",
)


class ArchitectureCapabilities(BaseModel):
    model_config = ConfigDict(extra="forbid")

    jtag: bool = False
    uart: bool = False
    spi: bool = False
    i2c: bool = False
    debug: bool = False
    peripheral_bus: bool = False
    firmware: bool = False
    firmware_update: bool = False
    bootloader: bool = False
    firmware_storage: bool = False
    nonvolatile_memory: bool = False
    memory: bool = False
    dma: bool = False
    cryptographic_engine: bool = False
    cache: bool = False
    fault_injection: bool = False
    voltage_glitch: bool = False
    physical_debug: bool = False
    test_pad: bool = False
    physical_access: bool = False
    power_measurement: bool = False
    side_channel_measurement: bool = False
    secure_boot: bool = False
    root_of_trust: bool = False
    fido_authenticator: bool = False

    def present(self) -> list[str]:
        return [name for name in _CAPABILITY_NAMES if getattr(self, name)]


class TropicConceptMetadata(BaseModel):
    model_config = ConfigDict(extra="forbid")

    surface_concepts: list[str] = Field(default_factory=list)
    vector_concepts: list[str] = Field(default_factory=list)
    product_tags: list[str] = Field(default_factory=list)
    pid_ids: list[str] = Field(default_factory=list)
    tid_ids: list[str] = Field(default_factory=list)
    requires_dma: bool = False
    requires_fido: bool = False
    requires_cache: bool = False
    requires_crypto: bool = False
    requires_debug: bool = False
    requires_firmware: bool = False
    requires_nvm: bool = False
    requires_bus: bool = False
    jtag_named: bool = False
    uart_named: bool = False
    communication_bus: bool = False
    extra_fault_injection: bool = False
    extra_uv: bool = False
    extra_test_pad: bool = False
    extra_timing_profile: bool = False
    required_capabilities: list[str] = Field(default_factory=list)


class TropicApplicabilityDecision(BaseModel):
    model_config = ConfigDict(extra="forbid")

    record_id: str
    classification: ApplicabilityClassification
    matched_architecture_concepts: list[str] = Field(default_factory=list)
    supporting_pid_ids: list[str] = Field(default_factory=list)
    supporting_tid_ids: list[str] = Field(default_factory=list)
    rationale: str = Field(min_length=1)


class TropicFilteredKnowledge(BaseModel):
    model_config = ConfigDict(extra="forbid")

    candidates: TropicKnowledgeContext
    decisions: list[TropicApplicabilityDecision] = Field(default_factory=list)
    applicable: TropicKnowledgeContext = Field(default_factory=TropicKnowledgeContext)


def tropic_concept_metadata(hit: TropicKnowledgeHit, tags: list[str], catalog: str) -> TropicConceptMetadata:
    surfaces = {label_key(label) for label in hit.surface_labels}
    vectors = {label_key(label) for label in hit.vector_labels}
    tag_keys = [label_key(tag) for tag in tags]
    blob_tags = " ".join(tag_keys)
    product = catalog == "fido" or any(marker in blob_tags for marker in _PRODUCT_TAG_MARKERS) or "solokey" in surfaces
    dma_required = bool(_DMA_RE.search(hit.attack)) or any("dma" in item for item in surfaces | vectors)
    communication_bus = bool(
        vectors & {"communication tampering", "signal injection", "bus transaction injection"}
    )
    extra_fi = (not communication_bus) and (
        any(any(marker in item for marker in _FI_VECTOR_MARKERS) for item in vectors)
    )
    required: list[str] = []
    if dma_required:
        required.append("dma")
    if product:
        required.append("fido_authenticator")
    extra_test_pad = (
        any("privileged access port" in item for item in vectors)
        or any("micro-probing" in item for item in tag_keys)
        or any("test pad" in item for item in surfaces | vectors | set(tag_keys))
    )
    if extra_fi:
        required.append("fault_injection")
        if any("voltage glitch" in item for item in vectors):
            required.append("voltage_glitch")
    if extra_test_pad:
        required.append("test_pad")
    if bool(surfaces & _DEBUG_SURFACES) or any("jtag" in item for item in surfaces | vectors):
        required.append("debug")
    return TropicConceptMetadata(
        surface_concepts=sorted(surfaces),
        vector_concepts=sorted(vectors),
        product_tags=sorted({tag for tag in tag_keys if any(marker in tag for marker in _PRODUCT_TAG_MARKERS)}),
        pid_ids=list(hit.pids),
        tid_ids=list(hit.tids),
        requires_dma=dma_required,
        requires_fido=product,
        requires_cache=bool(surfaces & _CACHE_SURFACES) or "cache state" in vectors or "shared memory" in vectors,
        requires_crypto=bool(surfaces & _CRYPTO_SURFACES),
        requires_debug=bool(surfaces & _DEBUG_SURFACES) or any("jtag" in item for item in surfaces | vectors),
        requires_firmware=bool(surfaces & _FIRMWARE_SURFACES),
        requires_nvm=bool(surfaces & _NVM_SURFACES),
        requires_bus=bool(surfaces & _BUS_SURFACES),
        jtag_named=any("jtag" in item for item in surfaces | vectors),
        uart_named=any("uart" in item for item in surfaces | vectors),
        communication_bus=communication_bus,
        extra_fault_injection=extra_fi,
        extra_uv=any("uv" in item for item in vectors | set(tag_keys)),
        extra_test_pad=extra_test_pad,
        extra_timing_profile=any("timing attack" in item or item == "profiling" for item in vectors),
        required_capabilities=list(dict.fromkeys(required)),
    )


def filter_tropic_applicability(
    capabilities: ArchitectureCapabilities,
    candidates: TropicKnowledgeContext,
    overlay: TropicKnowledgeIndex | None = None,
) -> TropicFilteredKnowledge:
    index = overlay or load_tropic_overlay()
    decisions = [_decide(hit, capabilities, index) for hit in candidates.hits]
    applicable_ids = {item.record_id for item in decisions if item.classification in {"direct", "conditional"}}
    applicable_hits = [hit for hit in candidates.hits if hit.record_id in applicable_ids]
    return TropicFilteredKnowledge(
        candidates=candidates,
        decisions=decisions,
        applicable=TropicKnowledgeContext(hits=applicable_hits),
    )


def _decide(
    hit: TropicKnowledgeHit,
    capabilities: ArchitectureCapabilities,
    overlay: TropicKnowledgeIndex,
) -> TropicApplicabilityDecision:
    record = overlay.get_record(hit.record_id)
    tags = list(record.tags) if record is not None else []
    meta = tropic_concept_metadata(hit, tags, hit.provenance.catalog)
    concepts = capabilities.present()
    supporting_pids = _supporting_pids(hit.pids, capabilities)

    if meta.requires_fido and not capabilities.fido_authenticator:
        return _result(
            hit.record_id,
            "not_relevant",
            concepts,
            supporting_pids,
            "Record metadata is FIDO/SoloKey/NitroKey-specific and the architecture has no authenticator concept.",
        )
    if meta.requires_dma and not capabilities.dma:
        return _result(
            hit.record_id,
            "not_relevant",
            concepts,
            supporting_pids,
            "Record requires DMA; architecture has no DMA capability. SPI/I2C is not DMA evidence.",
        )
    if meta.requires_cache and not capabilities.cache:
        return _result(
            hit.record_id,
            "not_relevant",
            concepts,
            supporting_pids,
            "Record requires cache/shared-memory; architecture has no cache capability.",
        )
    if meta.requires_crypto and not capabilities.cryptographic_engine:
        return _result(
            hit.record_id,
            "not_relevant",
            concepts,
            supporting_pids,
            "Record targets a cryptographic operation; architecture has no cryptographic engine.",
        )

    if meta.jtag_named and capabilities.jtag:
        return _result(
            hit.record_id,
            "direct",
            ["jtag", "debug"],
            supporting_pids,
            "Architecture has JTAG and the record metadata is a JTAG debug concept.",
        )
    if meta.uart_named and capabilities.uart and not meta.extra_fault_injection and not meta.extra_test_pad:
        return _result(
            hit.record_id,
            "direct",
            ["uart", "debug"],
            supporting_pids,
            "Architecture has UART and the record metadata is a UART debug concept.",
        )
    if meta.requires_bus and capabilities.peripheral_bus and meta.communication_bus:
        return _result(
            hit.record_id,
            "direct",
            [item for item in ("spi", "i2c", "peripheral_bus") if getattr(capabilities, item)],
            supporting_pids,
            "Architecture has SPI/I2C and the record is a bus-interface tampering class.",
        )
    if meta.extra_fault_injection and capabilities.fault_injection:
        matched = [
            item
            for item in ("fault_injection", "voltage_glitch", "physical_debug")
            if getattr(capabilities, item)
        ]
        return _result(
            hit.record_id,
            "direct",
            matched or ["fault_injection"],
            supporting_pids,
            "Architecture explicitly provides fault-injection capability matching the record vectors.",
        )
    has_physical_debug = capabilities.debug or capabilities.physical_debug
    if meta.requires_debug and not has_physical_debug:
        return _result(
            hit.record_id,
            "not_relevant",
            concepts,
            supporting_pids,
            "Record requires a debug interface and the architecture has no JTAG, UART, or test pad.",
        )
    if meta.requires_debug and has_physical_debug and (meta.extra_fault_injection or meta.extra_test_pad):
        return _result(
            hit.record_id,
            "conditional",
            [item for item in ("jtag", "uart", "debug", "physical_debug", "test_pad") if getattr(capabilities, item)],
            supporting_pids,
            "Debug ports exist, but the AD requires extra assumptions (fault injection or test pads).",
        )

    firmware_class = meta.requires_firmware or (meta.requires_nvm and (capabilities.firmware or capabilities.nonvolatile_memory or capabilities.memory))
    if firmware_class and (capabilities.firmware or capabilities.nonvolatile_memory or capabilities.memory):
        matched = [
            item
            for item in ("firmware", "firmware_update", "bootloader", "firmware_storage", "nonvolatile_memory", "memory")
            if getattr(capabilities, item)
        ]
        if meta.extra_fault_injection and meta.requires_debug:
            return _result(
                hit.record_id,
                "conditional",
                matched,
                supporting_pids,
                "Firmware/memory exists, but the AD also requires debug and fault injection.",
            )
        if meta.extra_timing_profile and "bootloader execution" not in meta.surface_concepts:
            return _result(
                hit.record_id,
                "conditional",
                matched,
                supporting_pids,
                "Firmware exists, but the AD is timing/SCA profiling rather than firmware-update integrity.",
            )
        if meta.extra_uv:
            return _result(
                hit.record_id,
                "conditional",
                matched,
                supporting_pids,
                "Firmware storage/memory exists, but the AD requires UV illumination not represented in the architecture.",
            )
        if meta.requires_firmware or meta.requires_nvm:
            return _result(
                hit.record_id,
                "direct",
                matched,
                supporting_pids,
                "Architecture firmware/NVM/memory is compatible with the record surface concepts.",
            )

    if meta.requires_firmware and not capabilities.firmware:
        return _result(
            hit.record_id,
            "not_relevant",
            concepts,
            supporting_pids,
            "Record is a firmware/bootloader AD and the architecture has no firmware capability.",
        )
    if meta.requires_bus and not capabilities.peripheral_bus:
        return _result(
            hit.record_id,
            "not_relevant",
            concepts,
            supporting_pids,
            "Record is a bus-interface AD and the architecture has no SPI/I2C capability.",
        )
    if meta.extra_fault_injection and not capabilities.fault_injection:
        return _result(
            hit.record_id,
            "unresolved",
            concepts,
            supporting_pids,
            "Record requires fault injection/voltage glitching not established as an architecture capability. JTAG/debug is not fault injection.",
        )
    return _result(
        hit.record_id,
        "unresolved",
        concepts,
        supporting_pids,
        "Insufficient architecture-concept compatibility to decide applicability.",
    )


def _supporting_pids(pids: list[str], capabilities: ArchitectureCapabilities) -> list[str]:
    supporting: list[str] = []
    if capabilities.debug and "PID-15" in pids:
        supporting.append("PID-15")
    if capabilities.peripheral_bus and "PID-13" in pids:
        supporting.append("PID-13")
    if capabilities.firmware and "PID-21" in pids:
        supporting.append("PID-21")
    return supporting


def _result(
    record_id: str,
    classification: ApplicabilityClassification,
    concepts: list[str],
    pids: list[str],
    rationale: str,
) -> TropicApplicabilityDecision:
    return TropicApplicabilityDecision(
        record_id=record_id,
        classification=classification,
        matched_architecture_concepts=list(dict.fromkeys(concepts)),
        supporting_pid_ids=list(pids),
        supporting_tid_ids=[],
        rationale=rationale,
    )
