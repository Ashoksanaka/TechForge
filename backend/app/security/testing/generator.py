from __future__ import annotations

from app.model.canonical import CanonicalModel
from app.model.entities import AttackSurface
from app.model.enums import PrivilegeLevel, TestStatus
from app.model.threats import AttackTree, SecurityTest, Threat
from app.security.attack_surface import detect_attack_surfaces
from app.security.attack_tree import generate_attack_trees
from app.security.testing.patterns import TestDraft, drafts_for_threat
from app.security.testing.safety import assert_safe
from app.security.threats import generate_threats


def generate_security_tests(model: CanonicalModel) -> list[SecurityTest]:
    working = _ensure_pipeline(model)
    trees_by_threat = {tree.threat: tree for tree in working.attack_trees}
    surfaces = {item.id: item for item in working.attack_surfaces}
    components = {item.id: item for item in working.components}
    tests: list[SecurityTest] = []
    seen: set[tuple[str, str, str, str]] = set()
    counters: dict[str, int] = {}

    for threat in working.threats:
        surface = surfaces.get(threat.attack_surface or "")
        component = components.get(threat.target)
        label = _label(surface, threat)
        tree = trees_by_threat.get(threat.id)
        privilege = component.privilege_level if component is not None else PrivilegeLevel.unknown
        for draft in drafts_for_threat(threat, surface, label, privilege):
            assert_safe(draft.objective, draft.expected_behavior, *draft.inputs)
            key = (threat.id, draft.type.value, threat.target, draft.objective)
            if key in seen:
                continue
            seen.add(key)
            counters[threat.id] = counters.get(threat.id, 0) + 1
            tests.append(
                SecurityTest(
                    id=f"stest_{threat.id}_{draft.type.value}_{counters[threat.id]}",
                    threat=threat.id,
                    attack_path=_attack_path(tree, draft),
                    type=draft.type,
                    target=threat.target,
                    objective=draft.objective,
                    inputs=list(draft.inputs),
                    expected_behavior=draft.expected_behavior,
                    status=TestStatus.not_run,
                    evidence=list(threat.evidence),
                )
            )
    return tests


def _ensure_pipeline(model: CanonicalModel) -> CanonicalModel:
    surfaces = model.attack_surfaces or detect_attack_surfaces(model)
    working = model if model.attack_surfaces else model.model_copy(update={"attack_surfaces": surfaces})
    threats = list(working.threats) if working.threats else generate_threats(working)
    working = working if working.threats else working.model_copy(update={"threats": threats})
    trees = list(working.attack_trees) if working.attack_trees else generate_attack_trees(working)
    return working if working.attack_trees else working.model_copy(update={"attack_trees": trees})


def _label(surface: AttackSurface | None, threat: Threat) -> str:
    if surface is not None:
        return surface.protocol or surface.name
    return threat.target


def _attack_path(tree: AttackTree | None, draft: TestDraft) -> str | None:
    if tree is None:
        return None
    if draft.path_hint:
        hint = draft.path_hint.lower()
        for node in tree.nodes:
            if hint in node.text.lower():
                return node.id
    return tree.root_goal
