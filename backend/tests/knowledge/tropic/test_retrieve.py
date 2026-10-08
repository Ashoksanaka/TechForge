from __future__ import annotations

import ast
from pathlib import Path

from app.ai.knowledge import retrieve_tropic_knowledge
from app.api.services.deterministic import enrich_canonical_model
from app.evaluation.dataset.loader import load_architecture_text, load_scenario
from app.evaluation.project_evaluation import GATEWAY_SCENARIO_ID
from app.extraction.mermaid import parse_mermaid
from app.extraction.semantic import build_canonical_model
from app.knowledge.tropic.retrieve import MAX_RETRIEVED_RECORDS, ArchitectureTokens, retrieve_from_tokens
from app.model.canonical import CanonicalModel


def _gateway_model() -> CanonicalModel:
    spec = load_scenario(GATEWAY_SCENARIO_ID)
    model = build_canonical_model(parse_mermaid(load_architecture_text(spec)), spec.architecture_file)
    enrich_canonical_model(model, run_validation=True)
    return model


def test_gateway_retrieval_is_deterministic_and_capped() -> None:
    model = _gateway_model()
    first = retrieve_tropic_knowledge(model)
    second = retrieve_tropic_knowledge(model)
    assert first.record_ids() == second.record_ids()
    assert 0 < len(first.hits) <= MAX_RETRIEVED_RECORDS
    assert "bt:knob" not in first.record_ids()
    assert all(not record_id.startswith("bt:") for record_id in first.record_ids())
    assert any(hit.record_id.startswith("software:") or "PID-21" in hit.pids or "PID-15" in hit.pids for hit in first.hits)
    assert all(hit.reasons for hit in first.hits)


def test_retrieval_does_not_create_canonical_entities() -> None:
    before = _gateway_model()
    snapshot = (
        [item.id for item in before.components],
        [item.id for item in before.interfaces],
        [item.id for item in before.attack_surfaces],
        [item.id for item in before.threats],
    )
    retrieve_tropic_knowledge(before)
    assert (
        [item.id for item in before.components],
        [item.id for item in before.interfaces],
        [item.id for item in before.attack_surfaces],
        [item.id for item in before.threats],
    ) == snapshot


def test_retrieve_module_does_not_import_canonical_model() -> None:
    path = Path(__file__).resolve().parents[3] / "app" / "knowledge" / "tropic" / "retrieve.py"
    tree = ast.parse(path.read_text())
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module)
    assert "app.model.canonical" not in names
    assert "app.model.entities" not in names


def test_mqtt_only_tokens_do_not_pull_full_catalog() -> None:
    context = retrieve_from_tokens(ArchitectureTokens(protocols=["MQTT"], names=["MQTT Service"], types=["network"]))
    assert "bt:knob" not in context.record_ids()
    assert len(context.hits) <= MAX_RETRIEVED_RECORDS
