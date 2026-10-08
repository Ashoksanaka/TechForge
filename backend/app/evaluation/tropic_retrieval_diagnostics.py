"""Observational diagnostics for existing TROPIC retrieval hits.

This explains why the current retriever returned a record. It does not change
ranking, aliases, tokenization, or the top-12 cap. It does not relabel Task
1.56 relevance. A retrieved record ≠ an applicable vulnerability.
"""

from __future__ import annotations

import re
from collections import Counter
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from app.ai.knowledge import _architecture_tokens, retrieve_tropic_knowledge
from app.evaluation.dataset.expected import SCENARIOS
from app.evaluation.metrics import quality_rate
from app.evaluation.tropic_retrieval_evaluation import GATEWAY_CURRENT_RECORD_IDS, _build_model
from app.evaluation.tropic_retrieval_references import reference_for
from app.knowledge.tropic.dictionaries import label_key, load_dictionaries
from app.knowledge.tropic.overlay import load_tropic_overlay
from app.knowledge.tropic.paths import tropic_dir
from app.knowledge.tropic.retrieve import (
    MATCHED_PID,
    MATCHED_SURFACE,
    MATCHED_TID,
    MATCHED_VECTOR,
    TropicKnowledgeHit,
    _query_keys,
)
from app.model.canonical import CanonicalModel

SCHEMA_VERSION = "tropic_retrieval_diag_v1"
_REVIEWED_APPLICABILITY = frozenset({"direct", "conditional", "not_relevant"})
_DMA_RE = re.compile(r"\bdma\b", re.IGNORECASE)
_PRODUCTION_REASONS = frozenset({MATCHED_SURFACE, MATCHED_VECTOR, MATCHED_PID, MATCHED_TID})

MatchingMechanism = Literal[
    "surface_label_match",
    "vector_label_match",
    "pid_match",
    "tid_match",
    "alias_match",
    "unknown_mechanism",
]
DiagnosticCategory = Literal[
    "direct_concept",
    "conditional_assumption",
    "fido_product_contamination",
    "firmware_debug_cross_contamination",
    "pid_or_debug_taxonomy_overlap",
    "narrative_dma_not_query",
    "unknown",
]
Relevance = Literal["direct", "conditional", "not_relevant", "not_reviewed"]

_REASON_TO_MECHANISM: dict[str, MatchingMechanism] = {
    MATCHED_SURFACE: "surface_label_match",
    MATCHED_VECTOR: "vector_label_match",
    MATCHED_PID: "pid_match",
    MATCHED_TID: "tid_match",
}


class RetrievalDiagnostic(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scenario_id: str
    record_id: str
    retrieval_rank: int
    retrieval_reason: list[str]
    matching_mechanisms: list[MatchingMechanism]
    matched_concepts: list[str] = Field(default_factory=list)
    matched_aliases: list[str] = Field(default_factory=list)
    matched_surface_terms: list[str] = Field(default_factory=list)
    matched_vector_terms: list[str] = Field(default_factory=list)
    matched_pid_ids: list[str] = Field(default_factory=list)
    matched_tid_ids: list[str] = Field(default_factory=list)
    v2_relevance: Relevance
    diagnostic_category: DiagnosticCategory
    review_rationale: str
    dma_in_architecture_query: bool = False
    dma_in_record_attack_text: bool = False


class FidoScenarioCounts(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scenario_id: str
    retrieved: int
    direct: int
    conditional: int
    not_relevant: int
    not_reviewed: int


class ScenarioRetrievalDiagnostics(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    scenario_id: str
    retrieved_record_ids: list[str]
    hits: list[RetrievalDiagnostic] = Field(default_factory=list)
    retrieved_records: int
    direct_hits: int = 0
    conditional_hits: int = 0
    not_relevant_hits: int = 0
    not_reviewed_hits: int = 0
    mechanism_occurrence_counts: dict[str, int] = Field(default_factory=dict)
    fido: FidoScenarioCounts
    cap_effect_unobservable: bool = True
    excluded_record_ids: list[str] = Field(default_factory=list)
    dma_in_architecture_query: bool = False


class TropicRetrievalDiagnosticsAggregate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    scenarios_evaluated: int
    total_retrieved_hits: int
    unique_retrieved_records: int
    direct_hits: int
    conditional_hits: int
    not_relevant_hits: int
    not_reviewed_hits: int
    mechanism_occurrence_counts: dict[str, int] = Field(default_factory=dict)
    direct_rate_for_mechanism: dict[str, float | None] = Field(default_factory=dict)
    fido_by_scenario: list[FidoScenarioCounts] = Field(default_factory=list)
    cap_effect_unobservable: bool = True
    repeatable: bool
    scenarios: list[ScenarioRetrievalDiagnostics] = Field(default_factory=list)


def evaluate_tropic_retrieval_diagnostics_scenario(scenario_id: str) -> ScenarioRetrievalDiagnostics:
    if scenario_id not in SCENARIOS:
        raise KeyError(f"Unknown scenario {scenario_id!r}")
    model = _build_model(scenario_id)
    context = retrieve_tropic_knowledge(model)
    tokens = _architecture_tokens(model)
    query_labels, query_pids = _query_keys(tokens)
    overlay = load_tropic_overlay()
    dictionaries = load_dictionaries(tropic_dir())
    dma_in_query = _dma_in_query(tokens, query_labels, query_pids)
    hits = [
        _diagnose_hit(
            scenario_id=scenario_id,
            rank=index,
            hit=hit,
            query_labels=query_labels,
            query_pids=query_pids,
            overlay=overlay,
            dictionaries=dictionaries,
            dma_in_query=dma_in_query,
        )
        for index, hit in enumerate(context.hits, start=1)
    ]
    fido_hits = [item for item in hits if item.record_id.startswith("fido:")]
    return ScenarioRetrievalDiagnostics(
        scenario_id=scenario_id,
        retrieved_record_ids=context.record_ids(),
        hits=hits,
        retrieved_records=len(hits),
        direct_hits=sum(1 for item in hits if item.v2_relevance == "direct"),
        conditional_hits=sum(1 for item in hits if item.v2_relevance == "conditional"),
        not_relevant_hits=sum(1 for item in hits if item.v2_relevance == "not_relevant"),
        not_reviewed_hits=sum(1 for item in hits if item.v2_relevance == "not_reviewed"),
        mechanism_occurrence_counts=_mechanism_counts(hits),
        fido=_fido_counts(scenario_id, fido_hits),
        cap_effect_unobservable=True,
        excluded_record_ids=[],
        dma_in_architecture_query=dma_in_query,
    )


def evaluate_tropic_retrieval_diagnostics() -> TropicRetrievalDiagnosticsAggregate:
    first = [evaluate_tropic_retrieval_diagnostics_scenario(scenario_id) for scenario_id in SCENARIOS]
    second = [evaluate_tropic_retrieval_diagnostics_scenario(scenario_id) for scenario_id in SCENARIOS]
    all_hits = [hit for row in first for hit in row.hits]
    reviewed_by_mechanism: Counter[str] = Counter()
    direct_by_mechanism: Counter[str] = Counter()
    for hit in all_hits:
        for mechanism in hit.matching_mechanisms:
            if hit.v2_relevance in _REVIEWED_APPLICABILITY:
                reviewed_by_mechanism[mechanism] += 1
            if hit.v2_relevance == "direct":
                direct_by_mechanism[mechanism] += 1
    mechanisms = sorted({mechanism for hit in all_hits for mechanism in hit.matching_mechanisms})
    return TropicRetrievalDiagnosticsAggregate(
        scenarios_evaluated=len(first),
        total_retrieved_hits=len(all_hits),
        unique_retrieved_records=len({hit.record_id for hit in all_hits}),
        direct_hits=sum(row.direct_hits for row in first),
        conditional_hits=sum(row.conditional_hits for row in first),
        not_relevant_hits=sum(row.not_relevant_hits for row in first),
        not_reviewed_hits=sum(row.not_reviewed_hits for row in first),
        mechanism_occurrence_counts=_mechanism_counts(all_hits),
        direct_rate_for_mechanism={
            mechanism: quality_rate(direct_by_mechanism[mechanism], reviewed_by_mechanism[mechanism])
            for mechanism in mechanisms
        },
        fido_by_scenario=[row.fido for row in first],
        cap_effect_unobservable=True,
        repeatable=all(
            a.retrieved_record_ids == b.retrieved_record_ids
            and [hit.retrieval_reason for hit in a.hits] == [hit.retrieval_reason for hit in b.hits]
            and [hit.matching_mechanisms for hit in a.hits] == [hit.matching_mechanisms for hit in b.hits]
            for a, b in zip(first, second, strict=True)
        ),
        scenarios=first,
    )


def diagnostic_record_ids_match_retrieval(scenario_id: str, model: CanonicalModel | None = None) -> bool:
    built = model or _build_model(scenario_id)
    retrieved = retrieve_tropic_knowledge(built)
    diagnosed = evaluate_tropic_retrieval_diagnostics_scenario(scenario_id)
    return diagnosed.retrieved_record_ids == retrieved.record_ids() and [
        hit.retrieval_reason for hit in diagnosed.hits
    ] == [list(hit.reasons) for hit in retrieved.hits]


def _diagnose_hit(
    *,
    scenario_id: str,
    rank: int,
    hit: TropicKnowledgeHit,
    query_labels: set[str],
    query_pids: set[str],
    overlay,
    dictionaries,
    dma_in_query: bool,
) -> RetrievalDiagnostic:
    record = overlay.get_record(hit.record_id)
    dictionary = dictionaries.get(hit.provenance.catalog) if record is not None else None
    own_surface = {label_key(label) for label in hit.surface_labels}
    own_vector = {label_key(label) for label in hit.vector_labels}
    expanded_surface = set(own_surface)
    expanded_vector = set(own_vector)
    if record is not None and dictionary is not None:
        for label in record.surface_labels:
            expanded_surface.update(dictionary.equivalent_surface_keys(label))
        for label in record.vector_labels:
            expanded_vector.update(dictionary.equivalent_vector_keys(label))
    surface_terms = sorted(query_labels & expanded_surface)
    vector_terms = sorted(query_labels & expanded_vector)
    alias_terms = sorted(
        ((query_labels & expanded_surface) - (query_labels & own_surface))
        | ((query_labels & expanded_vector) - (query_labels & own_vector))
    )
    matched_pids = sorted(query_pids & set(hit.pids))
    mechanisms: list[MatchingMechanism] = []
    for reason in hit.reasons:
        mapped = _REASON_TO_MECHANISM.get(reason)
        if mapped is None:
            mechanisms.append("unknown_mechanism")
        else:
            mechanisms.append(mapped)
    if alias_terms and "alias_match" not in mechanisms:
        mechanisms.append("alias_match")
    if any(reason not in _PRODUCTION_REASONS for reason in hit.reasons) and "unknown_mechanism" not in mechanisms:
        mechanisms.append("unknown_mechanism")
    mechanisms = list(dict.fromkeys(mechanisms))
    ref = reference_for(scenario_id, hit.record_id)
    relevance: Relevance = ref.relevance if ref is not None else "not_reviewed"
    rationale = ref.rationale if ref is not None else "No reviewed record-level applicability label for this retrieved hit."
    dma_in_attack = bool(_DMA_RE.search(hit.attack))
    return RetrievalDiagnostic(
        scenario_id=scenario_id,
        record_id=hit.record_id,
        retrieval_rank=rank,
        retrieval_reason=list(hit.reasons),
        matching_mechanisms=mechanisms,
        matched_concepts=_matched_concepts(ref.architecture_concept if ref is not None else "", surface_terms, vector_terms, matched_pids),
        matched_aliases=alias_terms,
        matched_surface_terms=surface_terms,
        matched_vector_terms=vector_terms,
        matched_pid_ids=matched_pids,
        matched_tid_ids=[],
        v2_relevance=relevance,
        diagnostic_category=_category(scenario_id, hit.record_id, relevance, dma_in_attack),
        review_rationale=rationale,
        dma_in_architecture_query=dma_in_query,
        dma_in_record_attack_text=dma_in_attack,
    )


def _matched_concepts(architecture_concept: str, surface_terms: list[str], vector_terms: list[str], pids: list[str]) -> list[str]:
    concepts: list[str] = []
    if architecture_concept:
        concepts.append(architecture_concept)
    concepts.extend(surface_terms)
    concepts.extend(vector_terms)
    concepts.extend(pids)
    return list(dict.fromkeys(concepts))


def _category(scenario_id: str, record_id: str, relevance: Relevance, dma_in_attack: bool) -> DiagnosticCategory:
    if dma_in_attack and record_id == "software:bus_contention":
        return "narrative_dma_not_query"
    if scenario_id == "firmware_update" and relevance == "not_relevant" and (
        record_id.startswith("fido:") or "dbg" in record_id
    ):
        return "firmware_debug_cross_contamination"
    if record_id.startswith("fido:") and relevance == "not_relevant":
        return "fido_product_contamination"
    if relevance == "direct":
        return "direct_concept"
    if relevance == "conditional":
        return "conditional_assumption"
    if relevance == "not_relevant":
        return "pid_or_debug_taxonomy_overlap"
    return "unknown"


def _fido_counts(scenario_id: str, hits: list[RetrievalDiagnostic]) -> FidoScenarioCounts:
    return FidoScenarioCounts(
        scenario_id=scenario_id,
        retrieved=len(hits),
        direct=sum(1 for item in hits if item.v2_relevance == "direct"),
        conditional=sum(1 for item in hits if item.v2_relevance == "conditional"),
        not_relevant=sum(1 for item in hits if item.v2_relevance == "not_relevant"),
        not_reviewed=sum(1 for item in hits if item.v2_relevance == "not_reviewed"),
    )


def _mechanism_counts(hits: list[RetrievalDiagnostic]) -> dict[str, int]:
    counts: Counter[str] = Counter()
    for hit in hits:
        counts.update(hit.matching_mechanisms)
    return dict(sorted(counts.items()))


def _dma_in_query(tokens, query_labels: set[str], query_pids: set[str]) -> bool:
    blob = " ".join([*tokens.protocols, *tokens.names, *tokens.types, *query_labels, *query_pids])
    return bool(_DMA_RE.search(blob))


GATEWAY_DIAGNOSTIC_RECORD_IDS = GATEWAY_CURRENT_RECORD_IDS
