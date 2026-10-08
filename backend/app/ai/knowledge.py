"""Architecture-token extraction and TROPIC knowledge context for AI prompts.

Retrieval is deterministic. TROPIC hits are external knowledge, not CanonicalModel entities.
Applicability is a post-retrieval filter and does not change candidate generation.
UNKNOWN security properties are not treated as disabled or absent.
"""

from __future__ import annotations

import re

from typing import Literal, cast

from pydantic import BaseModel, ConfigDict, Field

from app.knowledge.tropic.applicability import (
    ArchitectureCapabilities,
    TropicFilteredKnowledge,
    filter_tropic_applicability,
)
from app.knowledge.tropic.retrieve import ArchitectureTokens, TropicKnowledgeContext, TropicKnowledgeHit, retrieve_from_tokens
from app.model.canonical import CanonicalModel
from app.model.enums import SecurityStatus

AIContextClassification = Literal["direct", "conditional"]
_AI_INCLUDED = frozenset({"direct", "conditional"})

_DMA_RE = re.compile(r"\bdma\b", re.IGNORECASE)
_JTAG_RE = re.compile(r"\bjtag\b", re.IGNORECASE)
_UART_RE = re.compile(r"\buart\b", re.IGNORECASE)
_SPI_RE = re.compile(r"\bspi\b", re.IGNORECASE)
_I2C_RE = re.compile(r"\bi2c\b", re.IGNORECASE)
_BOOTLOADER_RE = re.compile(r"\bbootloader\b", re.IGNORECASE)
_FIRMWARE_UPDATE_RE = re.compile(r"firmware update|\bfw upgrade\b|\bfw update\b", re.IGNORECASE)
_FLASH_RE = re.compile(r"\bflash\b|firmware storage|firmware flash", re.IGNORECASE)
_FIDO_RE = re.compile(r"\bfido\b|solokey|nitrokey|\bu2f\b|webauthn", re.IGNORECASE)


_SECURE_BOOT_RE = re.compile(r"secure boot", re.IGNORECASE)
_ROT_RE = re.compile(r"root of trust|\brot\b", re.IGNORECASE)
_CRYPTO_ENGINE_RE = re.compile(r"cryptographic engine|\bcrypto engine\b", re.IGNORECASE)
_CACHE_RE = re.compile(r"\bcache\b", re.IGNORECASE)
_FI_CAP_RE = re.compile(r"fault injection|\bemfi\b", re.IGNORECASE)
_VOLTAGE_GLITCH_RE = re.compile(r"voltage glitch|glitch generator", re.IGNORECASE)
_TEST_PAD_RE = re.compile(r"test pad", re.IGNORECASE)
_POWER_MEAS_RE = re.compile(r"power measurement", re.IGNORECASE)
_SCA_MEAS_RE = re.compile(r"side.?channel measurement|power measurement", re.IGNORECASE)


class TropicAIContextItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    record_id: str = Field(min_length=1)
    classification: AIContextClassification
    architecture_concepts: list[str] = Field(default_factory=list)
    surface: list[str] = Field(default_factory=list)
    vector: list[str] = Field(default_factory=list)
    pids: list[str] = Field(default_factory=list)
    tids: list[str] = Field(default_factory=list)
    rationale: str = Field(min_length=1)


class TropicAIContext(BaseModel):
    """Bounded TROPIC knowledge for AI prompts. Not architecture evidence."""

    model_config = ConfigDict(extra="forbid")

    items: list[TropicAIContextItem] = Field(default_factory=list)
    applicable_hits: list[TropicKnowledgeHit] = Field(default_factory=list)

    def record_ids(self) -> list[str]:
        return [item.record_id for item in self.items]

    def to_knowledge_context(self) -> TropicKnowledgeContext:
        return TropicKnowledgeContext(hits=list(self.applicable_hits))

    def to_prompt_blob(self) -> dict:
        return {
            "architecture_facts": "Use canonical_model only. TROPIC does not prove entities exist.",
            "external_knowledge": [item.model_dump(mode="json") for item in self.items],
            "disclaimer": (
                "TROPIC knowledge describes possible embedded-security threats associated with "
                "concepts. It does not establish that those concepts exist in the analyzed architecture. "
                "Items marked conditional require extra assumptions. not_relevant and unresolved records "
                "are omitted and are not applicable security knowledge."
            ),
        }


def retrieve_tropic_knowledge(model: CanonicalModel) -> TropicKnowledgeContext:
    return retrieve_from_tokens(_architecture_tokens(model))


def retrieve_applicable_tropic_knowledge(model: CanonicalModel) -> TropicFilteredKnowledge:
    candidates = retrieve_tropic_knowledge(model)
    return filter_tropic_applicability(architecture_capabilities(model), candidates)


def build_tropic_ai_context(model: CanonicalModel) -> TropicAIContext:
    return tropic_ai_context_from_filtered(retrieve_applicable_tropic_knowledge(model))


def tropic_ai_context_from_candidates(model: CanonicalModel, candidates: TropicKnowledgeContext) -> TropicAIContext:
    return tropic_ai_context_from_filtered(filter_tropic_applicability(architecture_capabilities(model), candidates))


def tropic_ai_context_from_filtered(filtered: TropicFilteredKnowledge) -> TropicAIContext:
    hits = {hit.record_id: hit for hit in filtered.candidates.hits}
    items: list[TropicAIContextItem] = []
    applicable: list[TropicKnowledgeHit] = []
    for decision in filtered.decisions:
        if decision.classification not in _AI_INCLUDED:
            continue
        hit = hits.get(decision.record_id)
        if hit is None:
            continue
        items.append(
            TropicAIContextItem(
                record_id=decision.record_id,
                classification=cast(AIContextClassification, decision.classification),
                architecture_concepts=list(decision.matched_architecture_concepts),
                surface=list(hit.surface_labels),
                vector=list(hit.vector_labels),
                pids=list(hit.pids),
                tids=list(hit.tids),
                rationale=decision.rationale,
            )
        )
        applicable.append(hit)
    return TropicAIContext(items=items, applicable_hits=applicable)


def architecture_capabilities(model: CanonicalModel) -> ArchitectureCapabilities:
    text = _architecture_text(model)
    store_firmware = any(
        "firmware" in item.type.casefold() or "flash" in item.name.casefold() for item in model.data_stores
    )
    store_memory = any(
        "memory" in item.type.casefold() or "flash" in item.name.casefold() or "nvm" in item.name.casefold()
        for item in model.data_stores
    )
    jtag = bool(_JTAG_RE.search(text))
    uart = bool(_UART_RE.search(text))
    spi = bool(_SPI_RE.search(text))
    i2c = bool(_I2C_RE.search(text))
    voltage_glitch = bool(_VOLTAGE_GLITCH_RE.search(text))
    test_pad = bool(_TEST_PAD_RE.search(text))
    power_measurement = bool(_POWER_MEAS_RE.search(text))
    firmware_update = bool(_FIRMWARE_UPDATE_RE.search(text))
    bootloader = bool(_BOOTLOADER_RE.search(text))
    firmware_storage = bool(_FLASH_RE.search(text)) or store_firmware
    firmware = firmware_update or bootloader or firmware_storage
    fault_injection = bool(_FI_CAP_RE.search(text)) or voltage_glitch
    physical_debug = jtag or uart or test_pad
    return ArchitectureCapabilities(
        jtag=jtag,
        uart=uart,
        spi=spi,
        i2c=i2c,
        debug=jtag or uart,
        peripheral_bus=spi or i2c,
        firmware=firmware,
        firmware_update=firmware_update,
        bootloader=bootloader,
        firmware_storage=firmware_storage,
        nonvolatile_memory=firmware_storage or store_memory,
        memory=firmware_storage or store_memory,
        dma=bool(_DMA_RE.search(text)),
        cryptographic_engine=bool(_CRYPTO_ENGINE_RE.search(text)),
        cache=bool(_CACHE_RE.search(text)),
        fault_injection=fault_injection,
        voltage_glitch=voltage_glitch,
        physical_debug=physical_debug,
        test_pad=test_pad,
        physical_access=test_pad or physical_debug,
        power_measurement=power_measurement,
        side_channel_measurement=bool(_SCA_MEAS_RE.search(text)),
        secure_boot=bool(_SECURE_BOOT_RE.search(text)),
        root_of_trust=bool(_ROT_RE.search(text)),
        fido_authenticator=bool(_FIDO_RE.search(text)),
    )


def _architecture_text(model: CanonicalModel) -> str:
    parts: list[str] = [model.system.name]
    if model.system.description:
        parts.append(model.system.description)
    for item in model.components:
        parts.append(item.name)
        if item.technology:
            parts.append(item.technology)
        parts.append(item.type.value)
    for item in model.interfaces:
        parts.append(item.name)
        parts.append(item.type.value)
        if item.protocol:
            parts.append(item.protocol)
        parts.append(item.exposure.value)
    for item in model.attack_surfaces:
        parts.append(item.name)
        parts.append(item.category.value)
        if item.protocol:
            parts.append(item.protocol)
    for item in model.data_flows:
        if item.protocol:
            parts.append(item.protocol)
        parts.append(item.source)
        parts.append(item.destination)
    for item in model.data_stores:
        parts.append(item.name)
        parts.append(item.type)
    for item in model.security_properties:
        if item.value.casefold() == SecurityStatus.unknown.value:
            continue
        parts.append(item.name)
        parts.append(item.value)
    return " ".join(parts)


def _architecture_tokens(model: CanonicalModel) -> ArchitectureTokens:
    protocols: list[str] = []
    names: list[str] = []
    types: list[str] = []
    for item in model.interfaces:
        if item.protocol:
            protocols.append(item.protocol)
        names.append(item.name)
        types.append(item.type.value)
    for item in model.attack_surfaces:
        if item.protocol:
            protocols.append(item.protocol)
        names.append(item.name)
        types.append(item.category.value)
    for item in model.components:
        names.append(item.name)
        if item.technology:
            names.append(item.technology)
    for item in model.data_flows:
        if item.protocol:
            protocols.append(item.protocol)
    for item in model.data_stores:
        names.append(item.name)
    return ArchitectureTokens(protocols=protocols, names=names, types=types)
