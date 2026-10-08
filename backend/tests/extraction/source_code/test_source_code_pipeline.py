from __future__ import annotations

from pathlib import Path

from app.evaluation.project_evaluation import evaluate_project_scenario
from app.extraction.mermaid import parse_mermaid
from app.extraction.semantic import build_canonical_model
from app.extraction.source_code import analyze_source_code, overlapping_concepts
from app.model.enums import (
    ExtractionMethod,
    SourceType,
    TestStatus,
    ThreatFramework,
    ThreatStatus,
)

_FIXTURE = Path(__file__).resolve().parent / "fixtures" / "embedded_probe"
_MERMAID = (
    Path(__file__).resolve().parents[3]
    / "app"
    / "evaluation"
    / "dataset"
    / "architectures"
    / "connected_sensor_gateway.mmd"
)


def _result():
    return analyze_source_code(_FIXTURE)


def test_pipeline_builds_canonical_and_reuses_generators() -> None:
    result = _result()
    model = result.model
    assert result.ir.functions
    assert len(model.components) == 1
    assert model.attack_surfaces
    assert model.threats
    assert model.attack_trees
    assert model.security_tests
    assert model.test_results == []
    assert all(item.status is ThreatStatus.candidate for item in model.threats)
    frameworks = {item.framework for item in model.threats}
    assert ThreatFramework.STRIDE in frameworks
    assert ThreatFramework.EMB3D in frameworks


def test_relevant_surfaces_from_explicit_facts() -> None:
    surfaces = _result().model.attack_surfaces
    blob = " ".join(f"{item.name} {item.protocol or ''} {item.category.value}" for item in surfaces).lower()
    for token in ("network", "mqtt", "http", "https", "uart", "spi", "i2c", "jtag"):
        assert token in blob
    storageish = any(
        "flash" in f"{item.name} {item.protocol or ''} {item.category.value}".lower()
        or item.category.value in {"storage", "firmware"}
        for item in surfaces
    )
    assert storageish
    for surface in surfaces:
        assert surface.confidence > 0
        assert surface.evidence


def test_one_tree_per_threat_and_tests_not_run() -> None:
    model = _result().model
    assert len(model.attack_trees) == len(model.threats)
    assert {tree.threat for tree in model.attack_trees} == {item.id for item in model.threats}
    assert all(item.status is TestStatus.not_run for item in model.security_tests)
    assert model.test_results == []


def test_evidence_provenance_no_dangling_refs() -> None:
    result = _result()
    model = result.model
    catalog = {item.id for item in model.evidence}
    assert all(item.source_type is SourceType.source_code for item in model.evidence)
    assert all(item.extraction_method is ExtractionMethod.static_analysis for item in model.evidence)
    assert result.provenance.passed
    assert not result.provenance.dangling_entity_evidence
    assert not result.provenance.dangling_surface_evidence
    assert not result.provenance.dangling_threat_evidence
    assert not result.provenance.unresolved_threat_targets
    assert not result.provenance.unresolved_threat_surfaces
    assert not result.provenance.unresolved_tree_threats
    assert not result.provenance.unresolved_test_threats
    assert not result.provenance.unresolved_test_targets
    for surface in model.attack_surfaces:
        assert set(surface.evidence) <= catalog
    for threat in model.threats:
        assert threat.evidence
        assert set(threat.evidence) <= catalog
    entity_ids = {item.id for item in model.components + model.interfaces + model.data_stores + model.data_flows}
    entity_ids.add(model.system.id)
    entity_ids.update(item.id for item in model.attack_surfaces)
    for test in model.security_tests:
        assert test.target in entity_ids
        assert test.threat in {item.id for item in model.threats}


def test_negative_controls_no_unsupported_claims() -> None:
    model = _result().model
    titles = " ".join(f"{item.title} {item.description} {item.category}" for item in model.threats).lower()
    surface_blob = " ".join(f"{item.name} {item.protocol or ''}" for item in model.attack_surfaces).lower()
    assert "fault injection" not in titles
    assert "fault injection" not in surface_blob
    assert "root of trust" not in titles
    assert "side-channel" not in titles
    assert "side channel" not in titles
    assert "buffer overflow" not in titles
    assert "strcpy" not in titles
    assert "ssl_connect" not in titles
    assert not any("secure boot" in item.title.lower() for item in model.threats)
    https = next(item for item in model.interfaces if item.protocol == "HTTPS")
    assert https.encrypted.value == "unknown"
    assert https.authenticated.value == "unknown"
    assert all(iface.exposure.value == "unknown" for iface in model.interfaces)
    spi_ids = {item.id for item in model.interfaces if item.protocol == "SPI"}
    dma_ids = {item.id for item in model.interfaces if item.protocol == "DMA"}
    assert spi_ids.isdisjoint(dma_ids)
    assert all(item.status.value == "candidate" for item in model.threats)
    assert model.security_properties == []


def test_repeatable_full_pipeline() -> None:
    first = analyze_source_code(_FIXTURE)
    second = analyze_source_code(_FIXTURE)
    assert first.ir.model_dump(mode="json") == second.ir.model_dump(mode="json")
    assert first.model.model_dump(mode="json") == second.model.model_dump(mode="json")
    assert first.provenance.model_dump(mode="json") == second.provenance.model_dump(mode="json")


def test_overlapping_concepts_are_not_drift() -> None:
    source = _result().model
    mermaid = build_canonical_model(parse_mermaid(_MERMAID.read_text()), "connected_sensor_gateway.mmd")
    rows = overlapping_concepts(source, mermaid)
    by_concept = {row.concept: row for row in rows}
    for concept in ("MQTT", "UART", "SPI", "JTAG", "Flash"):
        assert by_concept[concept].present_in_both
        assert "drift" not in by_concept[concept].mermaid.lower()
        assert "drift" not in by_concept[concept].source_code.lower()


def test_gateway_baseline_unchanged() -> None:
    counts = evaluate_project_scenario("connected_sensor_gateway_analysis_only").analysis.actual_counts
    assert (
        counts.component_count,
        counts.interface_count,
        counts.data_flow_count,
        counts.attack_surface_count,
        counts.threat_count,
        counts.attack_tree_count,
        counts.security_test_count,
        counts.validation_result_count,
    ) == (6, 4, 8, 15, 58, 58, 117, 117)
