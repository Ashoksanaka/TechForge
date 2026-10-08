"""Deterministic architecture security pipeline shared by analysis and project flows."""

from __future__ import annotations

from app.model.canonical import CanonicalModel
from app.security.attack_surface import detect_attack_surfaces
from app.security.attack_tree import generate_attack_trees
from app.security.testing import generate_security_tests
from app.security.threats import generate_threats
from app.security.validation import execute_security_tests


def enrich_canonical_model(model: CanonicalModel, *, run_validation: bool = False) -> CanonicalModel:
    model.attack_surfaces = detect_attack_surfaces(model)
    model.threats = generate_threats(model)
    model.attack_trees = generate_attack_trees(model)
    model.security_tests = generate_security_tests(model)
    if run_validation:
        model.test_results = execute_security_tests(model, model.security_tests)
    return model
