from __future__ import annotations

import ast
from pathlib import Path

from app.evaluation.project_evaluation import GATEWAY_EXPECTED_COUNTS, GATEWAY_REFERENCE_VERSION, GATEWAY_SCENARIO_ID, evaluate_project_scenario
from app.knowledge.tropic import load_tropic_overlay
from app.security.threats.generator import generate_threats


TROPIC_DIR = Path(__file__).resolve().parents[3] / "app" / "knowledge" / "tropic"
GENERATOR = Path(__file__).resolve().parents[3] / "app" / "security" / "threats" / "generator.py"


def _imported_modules(path: Path) -> set[str]:
    tree = ast.parse(path.read_text())
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module)
    return names


def test_tropic_package_has_no_canonical_imports() -> None:
    for path in TROPIC_DIR.glob("*.py"):
        imported = _imported_modules(path)
        assert "app.model.canonical" not in imported
        assert "app.model.entities" not in imported
        assert "app.model.threats" not in imported
        assert "app.security.threats.generator" not in imported


def test_generate_threats_does_not_import_tropic() -> None:
    imported = _imported_modules(GENERATOR)
    assert not any(name.startswith("app.knowledge.tropic") for name in imported)
    text = GENERATOR.read_text()
    assert "tropic" not in text


def test_loading_overlay_does_not_change_gateway_counts() -> None:
    overlay = load_tropic_overlay()
    assert overlay.stats().total_ad_records == 120
    result = evaluate_project_scenario("connected_sensor_gateway_analysis_only")
    expected = GATEWAY_EXPECTED_COUNTS[(GATEWAY_SCENARIO_ID, GATEWAY_REFERENCE_VERSION)]
    assert result.analysis.actual_counts.model_dump() == expected
    assert generate_threats is not None
    assert result.analysis.actual_counts.component_count == 6
    assert result.analysis.actual_counts.interface_count == 4
    assert result.analysis.actual_counts.data_flow_count == 8
    assert result.analysis.actual_counts.attack_surface_count == 15
    assert result.analysis.actual_counts.threat_count == 58
    assert result.analysis.actual_counts.attack_tree_count == 58
    assert result.analysis.actual_counts.security_test_count == 117
    assert result.analysis.actual_counts.validation_result_count == 117
