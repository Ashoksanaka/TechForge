from __future__ import annotations

from pathlib import Path

from app.evaluation.dataset.expected import SCENARIOS, all_scenarios
from app.evaluation.dataset.models import DatasetScenario
from app.extraction.mermaid import parse_mermaid
from app.extraction.semantic import build_canonical_model
from app.model.canonical import CanonicalModel
from app.security.attack_surface import detect_attack_surfaces
from app.security.attack_tree import generate_attack_trees
from app.security.testing import generate_security_tests
from app.security.threats import generate_threats

_DATASET_ROOT = Path(__file__).resolve().parent


class UnknownScenarioError(KeyError):
    pass


def list_scenarios() -> list[DatasetScenario]:
    return all_scenarios()


def load_scenario(scenario_id: str) -> DatasetScenario:
    if scenario_id not in SCENARIOS:
        known = ", ".join(sorted(SCENARIOS))
        raise UnknownScenarioError(f"Unknown scenario {scenario_id!r}. Known: {known}")
    return SCENARIOS[scenario_id]


def load_architecture_text(scenario: DatasetScenario) -> str:
    path = _DATASET_ROOT / scenario.architecture_file
    return path.read_text()


def build_baseline(scenario: DatasetScenario | str) -> CanonicalModel:
    spec = load_scenario(scenario) if isinstance(scenario, str) else scenario
    ir = parse_mermaid(load_architecture_text(spec))
    model = build_canonical_model(ir, spec.architecture_file)
    model.attack_surfaces = detect_attack_surfaces(model)
    model.threats = generate_threats(model)
    model.attack_trees = generate_attack_trees(model)
    model.security_tests = generate_security_tests(model)
    return model
