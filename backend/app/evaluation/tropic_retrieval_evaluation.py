"""Deterministic evaluation of TROPIC retrieval quality.

This measures whether retrieval returns reviewed EMB3D PID/TID knowledge for
known architecture concepts, and how much unrelated or unreviewed knowledge
it returns. It does not measure LLM quality, vulnerability-detection accuracy,
or whether a retrieved TROPIC record is an applicable vulnerability.

High recall ≠ a correct threat model.
Low irrelevant retrieval ≠ high LLM quality.
A retrieved TROPIC record ≠ an applicable vulnerability.
A TROPIC TID/PID ≠ architecture evidence.
"""

from __future__ import annotations

import re
from collections import Counter
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from app.ai.knowledge import retrieve_tropic_knowledge
from app.api.services.deterministic import enrich_canonical_model
from app.evaluation.dataset.expected import SCENARIOS
from app.evaluation.dataset.loader import load_architecture_text, load_scenario
from app.evaluation.metrics import quality_rate
from app.evaluation.tropic_retrieval_references import expected_pid_ids, expected_record_ids, reference_for
from app.extraction.mermaid import parse_mermaid
from app.extraction.semantic import build_canonical_model
from app.knowledge.tropic.retrieve import MAX_RETRIEVED_RECORDS, TropicKnowledgeContext, TropicKnowledgeHit
from app.model.canonical import CanonicalModel

SCHEMA_VERSION = "tropic_retrieval_eval_v1"
RECORD_REF_SCHEMA = "tropic_retrieval_eval_v2"

ReferenceStatus = Literal["reviewed", "not_evaluated"]

REASON_CATEGORIES = {
    "matched_surface_label": "surface-label match",
    "matched_vector_label": "vector-label match",
    "matched_emb3d_pid": "PID match",
    "matched_emb3d_tid": "TID match",
}

GATEWAY_CURRENT_RECORD_IDS = [
    "fido:sca_deb",
    "fido:sca_i2c",
    "physical:fi_dbg",
    "fido:sca_sk_fi",
    "fido:sca_sk_microecc",
    "physical:attack_15",
    "physical:bus_tampering",
    "physical:jtag_reactivation",
    "software:boot_cf_sca",
    "software:buff_overflow_fi",
    "software:bus_contention",
    "software:code_exe",
]

# Conservative reviewed PID sets. MCU ≠ PID-11. TID sets are not_evaluated.
_REVIEWED_PIDS: dict[str, tuple[str, ...]] = {
    "connected_sensor_gateway": ("PID-15", "PID-13", "PID-21"),
    "firmware_update": ("PID-21",),
    "debug_interfaces": ("PID-15",),
    "peripheral_gateway": ("PID-13",),
}

_DMA_RE = re.compile(r"\bdma\b", re.IGNORECASE)

_NEGATIVE_UNKNOWN = "unknown_security_properties"
_NEGATIVE_HTTP = ("http_service", "https_service")


class ReviewedReference(BaseModel):
    model_config = ConfigDict(extra="forbid")

    pid_status: ReferenceStatus
    tid_status: ReferenceStatus
    expected_pids: list[str] = Field(default_factory=list)
    expected_tids: list[str] = Field(default_factory=list)
    notes: str = ""


class RetrievedHitEval(BaseModel):
    model_config = ConfigDict(extra="forbid")

    record_id: str
    pids: list[str]
    tids: list[str]
    reasons: list[str]
    reason_categories: list[str]
    classification: Literal["relevant", "irrelevant", "unreviewed"]


class ConceptHitEval(BaseModel):
    model_config = ConfigDict(extra="forbid")

    record_id: str
    architecture_concept: str
    retrieval_reason: list[str]
    relevance: Literal["direct", "conditional", "not_relevant", "not_reviewed"]
    review_rationale: str
    review_status: Literal["reviewed", "not_evaluated"]


class ConceptScenarioEval(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = RECORD_REF_SCHEMA
    architecture_concepts: list[str] = Field(default_factory=list)
    hits: list[ConceptHitEval] = Field(default_factory=list)
    expected_direct_record_ids: list[str] = Field(default_factory=list)
    expected_conditional_record_ids: list[str] = Field(default_factory=list)
    expected_not_relevant_record_ids: list[str] = Field(default_factory=list)
    expected_direct_pid_ids: list[str] = Field(default_factory=list)
    expected_conditional_pid_ids: list[str] = Field(default_factory=list)
    expected_direct_tid_ids: list[str] = Field(default_factory=list)
    expected_conditional_tid_ids: list[str] = Field(default_factory=list)
    tid_status: Literal["reviewed", "not_evaluated"] = "not_evaluated"
    reviewed_applicability_records: int = 0
    not_reviewed_records: int = 0
    direct_precision: float | None = None
    direct_recall: float | None = None
    conditional_coverage: float | None = None


class ScenarioRetrievalResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    scenario_id: str
    reference: ReviewedReference
    retrieved_record_ids: list[str]
    retrieved_pids: list[str]
    retrieved_tids: list[str]
    hits: list[RetrievedHitEval] = Field(default_factory=list)
    reason_category_counts: dict[str, int] = Field(default_factory=dict)
    relevant_record_ids: list[str] = Field(default_factory=list)
    irrelevant_record_ids: list[str] = Field(default_factory=list)
    unreviewed_record_ids: list[str] = Field(default_factory=list)
    pid_recall: float | None = None
    tid_recall: float | None = None
    retrieved_records: int
    relevant_records: int
    irrelevant_records: int
    unreviewed_records: int
    irrelevant_retrieval_rate: float | None = None
    unreviewed_retrieval_rate: float | None = None
    repeatable: bool
    cap_respected: bool
    negative_control_failures: list[str] = Field(default_factory=list)
    passed: bool
    concept_eval: ConceptScenarioEval = Field(default_factory=ConceptScenarioEval)


class TropicRetrievalEvalAggregate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    scenarios_evaluated: int
    scenarios_with_reviewed_reference_sets: int
    total_retrieved_records: int
    unique_retrieved_records: int
    pid_recall: float | None = None
    tid_recall: float | None = None
    irrelevant_retrieval_rate: float | None = None
    unreviewed_retrieval_rate: float | None = None
    negative_control_failures: list[str] = Field(default_factory=list)
    repeatability: bool
    passed: bool
    scenarios: list[ScenarioRetrievalResult] = Field(default_factory=list)
    record_ref_schema: str = RECORD_REF_SCHEMA
    direct_precision: float | None = None
    direct_recall: float | None = None
    conditional_coverage: float | None = None


def reviewed_reference(scenario_id: str) -> ReviewedReference:
    pids = list(_REVIEWED_PIDS.get(scenario_id, ()))
    if pids:
        return ReviewedReference(
            pid_status="reviewed",
            tid_status="not_evaluated",
            expected_pids=pids,
            expected_tids=[],
            notes="Reviewed PIDs from architecture concepts plus the retriever token table. TIDs not evaluated.",
        )
    notes = {
        "http_service": "HTTP has no TROPIC token-table mapping.",
        "https_service": "HTTPS has no TROPIC token-table mapping.",
        "privileged_service": "Privilege/HTTP are not in the TROPIC token table. Privilege UNKNOWN must not drive retrieval.",
        "unknown_security_properties": "UNKNOWN auth/encryption/privilege must not be treated as disabled or absent.",
    }.get(scenario_id, "No defended TROPIC PID/TID mapping for this architecture.")
    return ReviewedReference(
        pid_status="not_evaluated",
        tid_status="not_evaluated",
        expected_pids=[],
        expected_tids=[],
        notes=notes,
    )


def evaluate_tropic_retrieval_scenario(scenario_id: str) -> ScenarioRetrievalResult:
    if scenario_id not in SCENARIOS:
        raise KeyError(f"Unknown scenario {scenario_id!r}")
    model = _build_model(scenario_id)
    first = retrieve_tropic_knowledge(model)
    second = retrieve_tropic_knowledge(model)
    repeatable = _same_retrieval(first, second)
    reference = reviewed_reference(scenario_id)
    hits = [_classify_hit(hit, reference) for hit in first.hits]
    relevant = [hit.record_id for hit in hits if hit.classification == "relevant"]
    irrelevant = [hit.record_id for hit in hits if hit.classification == "irrelevant"]
    unreviewed = [hit.record_id for hit in hits if hit.classification == "unreviewed"]
    retrieved_pids = first.pids()
    retrieved_tids = first.tids()
    pid_recall = quality_rate(
        len(set(retrieved_pids) & set(reference.expected_pids)),
        len(reference.expected_pids),
        inapplicable=reference.pid_status != "reviewed",
    )
    tid_recall = quality_rate(
        len(set(retrieved_tids) & set(reference.expected_tids)),
        len(reference.expected_tids),
        inapplicable=reference.tid_status != "reviewed",
    )
    n = len(first.hits)
    reason_counts: Counter[str] = Counter()
    for hit in hits:
        reason_counts.update(hit.reason_categories)
    failures = _negative_control_failures(scenario_id, first, hits)
    cap_ok = n <= MAX_RETRIEVED_RECORDS
    passed = repeatable and cap_ok
    return ScenarioRetrievalResult(
        scenario_id=scenario_id,
        reference=reference,
        retrieved_record_ids=first.record_ids(),
        retrieved_pids=retrieved_pids,
        retrieved_tids=retrieved_tids,
        hits=hits,
        reason_category_counts=dict(sorted(reason_counts.items())),
        relevant_record_ids=relevant,
        irrelevant_record_ids=irrelevant,
        unreviewed_record_ids=unreviewed,
        pid_recall=pid_recall,
        tid_recall=tid_recall,
        retrieved_records=n,
        relevant_records=len(relevant),
        irrelevant_records=len(irrelevant),
        unreviewed_records=len(unreviewed),
        irrelevant_retrieval_rate=quality_rate(len(irrelevant), n),
        unreviewed_retrieval_rate=quality_rate(len(unreviewed), n),
        repeatable=repeatable,
        cap_respected=cap_ok,
        negative_control_failures=failures,
        passed=passed,
        concept_eval=_concept_eval(scenario_id, first),
    )


def evaluate_tropic_retrieval() -> TropicRetrievalEvalAggregate:
    rows = [evaluate_tropic_retrieval_scenario(scenario_id) for scenario_id in SCENARIOS]
    reviewed = [row for row in rows if row.reference.pid_status == "reviewed" or row.reference.tid_status == "reviewed"]
    all_ids = [record_id for row in rows for record_id in row.retrieved_record_ids]
    pid_hits = 0
    pid_expected = 0
    tid_hits = 0
    tid_expected = 0
    irrelevant = 0
    unreviewed = 0
    retrieved_with_ref = 0
    retrieved_all = 0
    for row in rows:
        retrieved_all += row.retrieved_records
        unreviewed += row.unreviewed_records
        if row.reference.pid_status == "reviewed":
            pid_expected += len(row.reference.expected_pids)
            pid_hits += len(set(row.retrieved_pids) & set(row.reference.expected_pids))
            retrieved_with_ref += row.retrieved_records
            irrelevant += row.irrelevant_records
        if row.reference.tid_status == "reviewed":
            tid_expected += len(row.reference.expected_tids)
            tid_hits += len(set(row.retrieved_tids) & set(row.reference.expected_tids))
    failures = [f"{row.scenario_id}:{item}" for row in rows for item in row.negative_control_failures]
    return TropicRetrievalEvalAggregate(
        scenarios_evaluated=len(rows),
        scenarios_with_reviewed_reference_sets=len(reviewed),
        total_retrieved_records=retrieved_all,
        unique_retrieved_records=len(set(all_ids)),
        pid_recall=quality_rate(pid_hits, pid_expected),
        tid_recall=quality_rate(tid_hits, tid_expected),
        irrelevant_retrieval_rate=quality_rate(irrelevant, retrieved_with_ref),
        unreviewed_retrieval_rate=quality_rate(unreviewed, retrieved_all),
        negative_control_failures=failures,
        repeatability=all(row.repeatable for row in rows),
        passed=all(row.passed for row in rows),
        scenarios=rows,
        record_ref_schema=RECORD_REF_SCHEMA,
        **_aggregate_concept_metrics(rows),
    )


def _build_model(scenario_id: str) -> CanonicalModel:
    spec = load_scenario(scenario_id)
    model = build_canonical_model(parse_mermaid(load_architecture_text(spec)), spec.architecture_file)
    return enrich_canonical_model(model, run_validation=True)


def _same_retrieval(first: TropicKnowledgeContext, second: TropicKnowledgeContext) -> bool:
    return (
        first.record_ids() == second.record_ids()
        and first.pids() == second.pids()
        and first.tids() == second.tids()
        and [hit.reasons for hit in first.hits] == [hit.reasons for hit in second.hits]
    )


def _classify_hit(hit: TropicKnowledgeHit, reference: ReviewedReference) -> RetrievedHitEval:
    categories = [REASON_CATEGORIES[reason] for reason in hit.reasons if reason in REASON_CATEGORIES]
    reviewed = reference.pid_status == "reviewed" or reference.tid_status == "reviewed"
    if not reviewed:
        classification: Literal["relevant", "irrelevant", "unreviewed"] = "unreviewed"
    else:
        pid_hit = bool(set(hit.pids) & set(reference.expected_pids)) if reference.pid_status == "reviewed" else False
        tid_hit = bool(set(hit.tids) & set(reference.expected_tids)) if reference.tid_status == "reviewed" else False
        classification = "relevant" if pid_hit or tid_hit else "irrelevant"
    return RetrievedHitEval(
        record_id=hit.record_id,
        pids=list(hit.pids),
        tids=list(hit.tids),
        reasons=list(hit.reasons),
        reason_categories=categories,
        classification=classification,
    )


def _negative_control_failures(
    scenario_id: str,
    context: TropicKnowledgeContext,
    hits: list[RetrievedHitEval],
) -> list[str]:
    failures: list[str] = []
    for hit in context.hits:
        blob = f"{hit.record_id} {hit.attack}"
        if _DMA_RE.search(blob):
            failures.append(f"dma_knowledge:{hit.record_id}")
    insecure_reasons = {"disabled", "absent", "unencrypted", "unauthenticated"}
    for hit in hits:
        lowered = " ".join(hit.reasons).lower()
        if any(token in lowered for token in insecure_reasons):
            failures.append(f"unknown_treated_as_insecure:{hit.record_id}")
    if scenario_id == _NEGATIVE_UNKNOWN:
        if any("unknown_treated_as_insecure" in item for item in failures):
            pass
    if scenario_id in _NEGATIVE_HTTP:
        # Unmatched HTTP/HTTPS producing TROPIC hits is unreviewed leakage, recorded on the result.
        pass
    return failures


_REVIEWED_APPLICABILITY = frozenset({"direct", "conditional", "not_relevant"})


def _concept_eval(scenario_id: str, context: TropicKnowledgeContext) -> ConceptScenarioEval:
    hits = [_concept_hit(scenario_id, hit) for hit in context.hits]
    expected_direct = expected_record_ids(scenario_id, "direct")
    expected_conditional = expected_record_ids(scenario_id, "conditional")
    expected_not_relevant = expected_record_ids(scenario_id, "not_relevant")
    retrieved = set(context.record_ids())
    reviewed_hits = [hit for hit in hits if hit.relevance in _REVIEWED_APPLICABILITY]
    direct_hits = [hit for hit in hits if hit.relevance == "direct"]
    concepts = list(dict.fromkeys(hit.architecture_concept for hit in hits if hit.architecture_concept))
    return ConceptScenarioEval(
        architecture_concepts=concepts,
        hits=hits,
        expected_direct_record_ids=expected_direct,
        expected_conditional_record_ids=expected_conditional,
        expected_not_relevant_record_ids=expected_not_relevant,
        expected_direct_pid_ids=expected_pid_ids(scenario_id, "direct"),
        expected_conditional_pid_ids=expected_pid_ids(scenario_id, "conditional"),
        expected_direct_tid_ids=[],
        expected_conditional_tid_ids=[],
        tid_status="not_evaluated",
        reviewed_applicability_records=len(reviewed_hits),
        not_reviewed_records=sum(1 for hit in hits if hit.relevance == "not_reviewed"),
        direct_precision=quality_rate(len(direct_hits), len(reviewed_hits)),
        direct_recall=quality_rate(len(retrieved & set(expected_direct)), len(expected_direct)),
        conditional_coverage=quality_rate(
            len(retrieved & set(expected_conditional)),
            len(expected_conditional),
        ),
    )


def _concept_hit(scenario_id: str, hit: TropicKnowledgeHit) -> ConceptHitEval:
    ref = reference_for(scenario_id, hit.record_id)
    if ref is None:
        return ConceptHitEval(
            record_id=hit.record_id,
            architecture_concept="",
            retrieval_reason=list(hit.reasons),
            relevance="not_reviewed",
            review_rationale="No reviewed record-level applicability label for this retrieved hit.",
            review_status="not_evaluated",
        )
    return ConceptHitEval(
        record_id=hit.record_id,
        architecture_concept=ref.architecture_concept,
        retrieval_reason=list(hit.reasons),
        relevance=ref.relevance,
        review_rationale=ref.rationale,
        review_status=ref.review_status,
    )


def _aggregate_concept_metrics(rows: list[ScenarioRetrievalResult]) -> dict[str, float | None]:
    direct_num = 0
    reviewed_denom = 0
    recall_num = 0
    recall_denom = 0
    cond_num = 0
    cond_denom = 0
    for row in rows:
        concept = row.concept_eval
        reviewed_denom += concept.reviewed_applicability_records
        direct_num += sum(1 for hit in concept.hits if hit.relevance == "direct")
        recall_denom += len(concept.expected_direct_record_ids)
        recall_num += len(set(row.retrieved_record_ids) & set(concept.expected_direct_record_ids))
        cond_denom += len(concept.expected_conditional_record_ids)
        cond_num += len(set(row.retrieved_record_ids) & set(concept.expected_conditional_record_ids))
    return {
        "direct_precision": quality_rate(direct_num, reviewed_denom),
        "direct_recall": quality_rate(recall_num, recall_denom),
        "conditional_coverage": quality_rate(cond_num, cond_denom),
    }
