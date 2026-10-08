from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from app.knowledge.tropic.dictionaries import label_key, load_dictionaries
from app.knowledge.tropic.models import TropicAdRecord, TropicProvenance
from app.knowledge.tropic.overlay import TropicKnowledgeIndex, load_tropic_overlay
from app.knowledge.tropic.paths import tropic_dir

MAX_RETRIEVED_RECORDS = 12
MATCHED_SURFACE = "matched_surface_label"
MATCHED_VECTOR = "matched_vector_label"
MATCHED_PID = "matched_emb3d_pid"
MATCHED_TID = "matched_emb3d_tid"

# Conservative architecture token → TROPIC label / PID. Not MCU→PID-11.
_TOKEN_LABELS: dict[str, tuple[str, ...]] = {
    "jtag": ("Debug Interface",),
    "uart": ("Debug Interface",),
    "spi": ("Bus Interface", "BUS"),
    "i2c": ("Bus Interface", "BUS"),
    "bootloader": ("Bootloader", "Bootloader Execution"),
    "firmware": ("Bootloader", "Firmware", "FW"),
}
_TOKEN_PIDS: dict[str, tuple[str, ...]] = {
    "jtag": ("PID-15",),
    "uart": ("PID-15",),
    "spi": ("PID-13",),
    "i2c": ("PID-13",),
    "bootloader": ("PID-21",),
    "firmware": ("PID-21",),
}
_PHRASES: tuple[tuple[str, str], ...] = (
    ("firmware update", "firmware"),
    ("firmware flash", "firmware"),
    ("jtag debug", "jtag"),
    ("uart console", "uart"),
)
_STOPWORDS = {
    "mcu",
    "cpu",
    "gateway",
    "cloud",
    "sensor",
    "handler",
    "service",
    "manager",
    "external",
    "embedded",
    "connected",
    "monitoring",
    "application",
    "system",
    "device",
    "network",
    "physical",
    "unknown",
    "mqtt",
}


class ArchitectureTokens(BaseModel):
    model_config = ConfigDict(extra="forbid")

    protocols: list[str] = Field(default_factory=list)
    names: list[str] = Field(default_factory=list)
    types: list[str] = Field(default_factory=list)


class TropicKnowledgeHit(BaseModel):
    model_config = ConfigDict(extra="forbid")

    record_id: str = Field(min_length=1)
    attack: str = Field(min_length=1)
    defenses: list[str] = Field(default_factory=list)
    surface_labels: list[str] = Field(default_factory=list)
    vector_labels: list[str] = Field(default_factory=list)
    pids: list[str] = Field(default_factory=list)
    tids: list[str] = Field(default_factory=list)
    cve: list[str] = Field(default_factory=list)
    cwe: list[str] = Field(default_factory=list)
    capec: list[str] = Field(default_factory=list)
    provenance: TropicProvenance
    reasons: list[str] = Field(default_factory=list)


class TropicKnowledgeContext(BaseModel):
    model_config = ConfigDict(extra="forbid")

    hits: list[TropicKnowledgeHit] = Field(default_factory=list)

    def record_ids(self) -> list[str]:
        return [hit.record_id for hit in self.hits]

    def pids(self) -> list[str]:
        return sorted({pid for hit in self.hits for pid in hit.pids})

    def tids(self) -> list[str]:
        return sorted({tid for hit in self.hits for tid in hit.tids})

    def to_prompt_blob(self) -> dict:
        return {
            "architecture_facts": "Use canonical_model only. TROPIC does not prove entities exist.",
            "external_knowledge": [hit.model_dump(mode="json") for hit in self.hits],
            "disclaimer": (
                "TROPIC knowledge describes possible embedded-security threats associated with "
                "concepts. It does not establish that those concepts exist in the analyzed architecture."
            ),
        }


def retrieve_from_tokens(
    tokens: ArchitectureTokens,
    overlay: TropicKnowledgeIndex | None = None,
) -> TropicKnowledgeContext:
    index = overlay or load_tropic_overlay()
    dictionaries = load_dictionaries(tropic_dir())
    query_labels, query_pids = _query_keys(tokens)
    scored: list[tuple[int, str, TropicKnowledgeHit]] = []
    for record in index.get_all_records():
        hit = _match_record(record, dictionaries[record.provenance.catalog], query_labels, query_pids)
        if hit is None:
            continue
        scored.append((-len(hit.reasons), hit.record_id, hit))
    scored.sort()
    return TropicKnowledgeContext(hits=[item[2] for item in scored[:MAX_RETRIEVED_RECORDS]])


def _query_keys(tokens: ArchitectureTokens) -> tuple[set[str], set[str]]:
    raw: list[str] = []
    raw.extend(tokens.protocols)
    raw.extend(tokens.names)
    raw.extend(tokens.types)
    joined = " ".join(raw).casefold()
    expanded: list[str] = list(raw)
    for phrase, token in _PHRASES:
        if phrase in joined:
            expanded.append(token)
    labels: set[str] = set()
    pids: set[str] = set()
    for item in expanded:
        for part in _split(item):
            if part in _STOPWORDS or len(part) < 3:
                continue
            labels.add(part)
            labels.update(label_key(value) for value in _TOKEN_LABELS.get(part, ()))
            pids.update(_TOKEN_PIDS.get(part, ()))
    return labels, pids


def _match_record(
    record: TropicAdRecord,
    dictionary,
    query_labels: set[str],
    query_pids: set[str],
) -> TropicKnowledgeHit | None:
    reasons: list[str] = []
    surface_keys = set()
    for label in record.surface_labels:
        surface_keys.update(dictionary.equivalent_surface_keys(label))
        surface_keys.add(label_key(label))
    vector_keys = set()
    for label in record.vector_labels:
        vector_keys.update(dictionary.equivalent_vector_keys(label))
        vector_keys.add(label_key(label))
    if query_labels & surface_keys:
        reasons.append(MATCHED_SURFACE)
    if query_labels & vector_keys:
        reasons.append(MATCHED_VECTOR)
    if query_pids & set(record.pids):
        reasons.append(MATCHED_PID)
    if not reasons:
        return None
    return TropicKnowledgeHit(
        record_id=record.id,
        attack=record.attack,
        defenses=[f"{item.policy}: {', '.join(item.mechanisms)}".rstrip(": ") for item in record.defenses],
        surface_labels=list(record.surface_labels),
        vector_labels=list(record.vector_labels),
        pids=list(record.pids),
        tids=list(record.tids),
        cve=list(record.cve),
        cwe=list(record.cwe),
        capec=list(record.capec),
        provenance=record.provenance,
        reasons=sorted(dict.fromkeys(reasons)),
    )


def _split(value: str) -> list[str]:
    cleaned = "".join(ch.lower() if ch.isalnum() else " " for ch in value)
    return [part for part in cleaned.split() if part]
