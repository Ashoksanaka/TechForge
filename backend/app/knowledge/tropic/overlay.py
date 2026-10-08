from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from app.knowledge.tropic.catalog import RawAdRecord, load_catalog_mitre
from app.knowledge.tropic.dictionaries import CatalogDictionary, load_dictionaries, normalize_emb3d_id
from app.knowledge.tropic.errors import TropicOverlayError
from app.knowledge.tropic.models import Emb3dObjectRef, TropicAdRecord, TropicOverlayStats
from app.knowledge.tropic.paths import tropic_dir
from app.knowledge.tropic.stats import compute_stats
from app.knowledge.tropic.stix import Emb3dStixIndex, load_stix_index


class TropicKnowledgeIndex:
    """Read-only ADF ↔ EMB3D overlay. Does not mutate architecture models."""

    def __init__(
        self,
        records: list[TropicAdRecord],
        stats: TropicOverlayStats,
        emb3d_objects: dict[str, Emb3dObjectRef],
    ) -> None:
        self._records = tuple(sorted(records, key=lambda item: item.id))
        self._by_id = {item.id: item for item in self._records}
        self._stats = stats
        self._emb3d_objects = emb3d_objects

    def get_all_records(self) -> list[TropicAdRecord]:
        return list(self._records)

    def get_record(self, record_id: str) -> TropicAdRecord | None:
        return self._by_id.get(record_id)

    def find_by_pid(self, pid: str) -> list[TropicAdRecord]:
        target = normalize_emb3d_id(pid, "PID-")
        return [item for item in self._records if target in item.pids]

    def find_by_tid(self, tid: str) -> list[TropicAdRecord]:
        target = normalize_emb3d_id(tid, "TID-")
        return [item for item in self._records if target in item.tids]

    def find_by_surface(self, label: str) -> list[TropicAdRecord]:
        key = _label_key(label)
        return [item for item in self._records if any(_label_key(value) == key for value in item.surface_labels)]

    def find_by_vector(self, label: str) -> list[TropicAdRecord]:
        key = _label_key(label)
        return [item for item in self._records if any(_label_key(value) == key for value in item.vector_labels)]

    def stats(self) -> TropicOverlayStats:
        return self._stats

    def emb3d_object(self, emb3d_id: str) -> Emb3dObjectRef | None:
        return self._emb3d_objects.get(emb3d_id)


def load_tropic_overlay(root: Path | None = None) -> TropicKnowledgeIndex:
    resolved = tropic_dir(root)
    return _load_cached(str(resolved))


@lru_cache(maxsize=8)
def _load_cached(root: str) -> TropicKnowledgeIndex:
    return _build_overlay(Path(root))


def clear_tropic_overlay_cache() -> None:
    _load_cached.cache_clear()


def _build_overlay(root: Path) -> TropicKnowledgeIndex:
    dictionaries = load_dictionaries(root)
    stix = load_stix_index(root)
    raw_records = load_catalog_mitre(root)
    records = [_join_record(raw, dictionaries[raw.catalog], stix) for raw in raw_records]
    dict_pids = {pid for dictionary in dictionaries.values() for pid in dictionary.referenced_pids()}
    dict_tids = {tid for dictionary in dictionaries.values() for tid in dictionary.referenced_tids()}
    missing_pids = sorted(pid for pid in dict_pids if not stix.contains(pid))
    missing_tids = sorted(tid for tid in dict_tids if not stix.contains(tid))
    if missing_pids or missing_tids:
        raise TropicOverlayError(
            "TROPIC dictionaries reference EMB3D IDs missing from bundled STIX: "
            f"pids={missing_pids} tids={missing_tids}"
        )
    used = {ident for record in records for ident in (*record.pids, *record.tids)}
    emb3d_objects = {ident: stix.require(ident) for ident in sorted(used)}
    stats = compute_stats(records, missing_pids=0, missing_tids=0)
    return TropicKnowledgeIndex(records, stats, emb3d_objects)


def _join_record(raw: RawAdRecord, dictionary: CatalogDictionary, stix: Emb3dStixIndex) -> TropicAdRecord:
    pids: list[str] = []
    for label in raw.surface_labels:
        pid = dictionary.pid_for_surface(label)
        if pid is not None:
            pids.append(pid)
    tids: list[str] = []
    for label in raw.vector_labels:
        tid = dictionary.tid_for_vector(label)
        if tid is not None:
            tids.append(tid)
    pids = sorted(dict.fromkeys(pids))
    tids = sorted(dict.fromkeys(tids))
    if not pids:
        raise TropicOverlayError(
            f"{raw.provenance.source_file}#{raw.record_id} resolved no EMB3D PID from surf labels"
        )
    if not tids:
        raise TropicOverlayError(
            f"{raw.provenance.source_file}#{raw.record_id} resolved no EMB3D TID from vect labels"
        )
    for pid in pids:
        stix.require(pid)
    for tid in tids:
        stix.require(tid)
    return TropicAdRecord(
        id=f"{raw.catalog}:{raw.record_id}",
        attack=raw.attack,
        defenses=raw.defenses,
        surface_labels=list(raw.surface_labels),
        vector_labels=list(raw.vector_labels),
        attacker_models=list(raw.attacker_models),
        tags=list(raw.tags),
        cve=list(raw.cve),
        cwe=list(raw.cwe),
        capec=list(raw.capec),
        risk=raw.risk,
        year=raw.year,
        pids=pids,
        tids=tids,
        provenance=raw.provenance,
    )


def _label_key(label: str) -> str:
    return " ".join(label.strip().casefold().split())
