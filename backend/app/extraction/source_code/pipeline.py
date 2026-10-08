"""Deterministic C/C++ source-code security analysis using existing generators.

Offline. Does not execute tests, call LLMs, or compare architecture vs source as drift.
"""

from __future__ import annotations

from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from app.api.services.deterministic import enrich_canonical_model
from app.extraction.source_code.canonical import build_source_code_canonical_model
from app.extraction.source_code.extractor import extract_source_tree
from app.extraction.source_code.models import SourceCodeIR
from app.model.canonical import CanonicalModel
from app.model.enums import SourceType


class ProvenanceDiagnostics(BaseModel):
    model_config = ConfigDict(extra="forbid")

    evidence_count: int
    dangling_entity_evidence: list[str] = Field(default_factory=list)
    dangling_surface_evidence: list[str] = Field(default_factory=list)
    dangling_threat_evidence: list[str] = Field(default_factory=list)
    unresolved_threat_targets: list[str] = Field(default_factory=list)
    unresolved_threat_surfaces: list[str] = Field(default_factory=list)
    unresolved_tree_threats: list[str] = Field(default_factory=list)
    unresolved_test_threats: list[str] = Field(default_factory=list)
    unresolved_test_targets: list[str] = Field(default_factory=list)
    non_source_code_evidence: list[str] = Field(default_factory=list)
    passed: bool


class ConceptOverlapRow(BaseModel):
    model_config = ConfigDict(extra="forbid")

    concept: str
    mermaid: str
    source_code: str
    present_in_both: bool


class SourceCodeAnalysisResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ir: SourceCodeIR
    model: CanonicalModel
    provenance: ProvenanceDiagnostics
    notes: list[str] = Field(default_factory=list)


def analyze_source_code(root: str | Path) -> SourceCodeAnalysisResult:
    ir = extract_source_tree(Path(root))
    base = build_source_code_canonical_model(ir)
    model = enrich_canonical_model(base.model_copy(deep=True), run_validation=False)
    return SourceCodeAnalysisResult(
        ir=ir,
        model=model,
        provenance=_provenance(model),
        notes=[
            "Source code is implementation evidence, not a vulnerability finding.",
            "Deterministic attack-surface, STRIDE/EMB3D, tree, and test generators are reused unchanged.",
            "UNKNOWN security properties remain unknown. Tests are specifications with status not_run.",
            "No live LLM, no hardware execution, and no architecture-vs-source drift.",
        ],
    )


def overlapping_concepts(source_model: CanonicalModel, mermaid_model: CanonicalModel) -> list[ConceptOverlapRow]:
    return [
        _row("MQTT", mermaid_model, source_model, _has_protocol, "MQTT"),
        _row("UART", mermaid_model, source_model, _has_protocol, "UART"),
        _row("SPI", mermaid_model, source_model, _has_protocol, "SPI"),
        _row("JTAG", mermaid_model, source_model, _has_protocol, "JTAG"),
        _row("Flash", mermaid_model, source_model, _has_flash, None),
    ]


def _row(concept: str, mermaid: CanonicalModel, source: CanonicalModel, checker, token: str | None) -> ConceptOverlapRow:
    mermaid_hit = checker(mermaid, token)
    source_hit = checker(source, token)
    return ConceptOverlapRow(
        concept=concept,
        mermaid="explicit architecture protocol/entity" if mermaid_hit else "not represented",
        source_code="explicit source indicator/API" if source_hit else "not represented",
        present_in_both=mermaid_hit and source_hit,
    )


def _has_protocol(model: CanonicalModel, token: str | None) -> bool:
    if not token:
        return False
    needle = token.upper()
    blobs: list[str] = []
    for iface in model.interfaces:
        blobs.append(f"{iface.name} {iface.protocol or ''}")
    for item in model.components:
        blobs.append(item.name)
    for flow in model.data_flows:
        blobs.append(f"{flow.protocol or ''} {flow.data or ''}")
    return any(needle in blob.upper() for blob in blobs)


def _has_flash(model: CanonicalModel, _token: str | None) -> bool:
    return any("flash" in (item.type or "").lower() or "flash" in item.name.lower() for item in model.data_stores)


def _entity_ids(model: CanonicalModel) -> set[str]:
    ids = {model.system.id}
    for collection in (
        model.external_entities,
        model.components,
        model.interfaces,
        model.data_flows,
        model.data_stores,
        model.assets,
        model.trust_boundaries,
        model.security_properties,
        model.attack_surfaces,
        model.threats,
        model.attack_trees,
        model.security_tests,
    ):
        ids.update(item.id for item in collection)
    return ids


def _dangling(refs: list[str], catalog: set[str]) -> list[str]:
    return sorted({item for item in refs if item not in catalog})


def _provenance(model: CanonicalModel) -> ProvenanceDiagnostics:
    evidence_catalog = {item.id for item in model.evidence}
    entities = (
        list(model.components)
        + list(model.interfaces)
        + list(model.data_flows)
        + list(model.data_stores)
        + list(model.attack_surfaces)
    )
    dangling_entity = []
    for item in entities:
        dangling_entity.extend(_dangling(item.evidence, evidence_catalog))
    dangling_surface = []
    for item in model.attack_surfaces:
        dangling_surface.extend(_dangling(item.evidence, evidence_catalog))
    dangling_threat = []
    for item in model.threats:
        dangling_threat.extend(_dangling(item.evidence, evidence_catalog))
    targets = _entity_ids(model)
    unresolved_threat_targets = sorted({item.target for item in model.threats if item.target not in targets})
    surface_ids = {item.id for item in model.attack_surfaces}
    unresolved_threat_surfaces = sorted(
        {
            item.attack_surface
            for item in model.threats
            if item.attack_surface and item.attack_surface not in surface_ids
        }
    )
    threat_ids = {item.id for item in model.threats}
    unresolved_trees = sorted({tree.threat for tree in model.attack_trees if tree.threat not in threat_ids})
    unresolved_test_threats = sorted({test.threat for test in model.security_tests if test.threat not in threat_ids})
    unresolved_test_targets = sorted({test.target for test in model.security_tests if test.target not in targets})
    non_source = [item.id for item in model.evidence if item.source_type is not SourceType.source_code]
    passed = not any(
        [
            dangling_entity,
            dangling_surface,
            dangling_threat,
            unresolved_threat_targets,
            unresolved_threat_surfaces,
            unresolved_trees,
            unresolved_test_threats,
            unresolved_test_targets,
            non_source,
        ]
    )
    return ProvenanceDiagnostics(
        evidence_count=len(model.evidence),
        dangling_entity_evidence=sorted(set(dangling_entity)),
        dangling_surface_evidence=sorted(set(dangling_surface)),
        dangling_threat_evidence=sorted(set(dangling_threat)),
        unresolved_threat_targets=unresolved_threat_targets,
        unresolved_threat_surfaces=unresolved_threat_surfaces,
        unresolved_tree_threats=unresolved_trees,
        unresolved_test_threats=unresolved_test_threats,
        unresolved_test_targets=unresolved_test_targets,
        non_source_code_evidence=non_source,
        passed=passed,
    )
