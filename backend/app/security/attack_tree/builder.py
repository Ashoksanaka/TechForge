from __future__ import annotations

from app.model.canonical import CanonicalModel
from app.model.enums import AttackNodeType
from app.model.threats import AttackTree, AttackTreeNode, Threat
from app.security.attack_surface import detect_attack_surfaces
from app.security.attack_tree.patterns import TreePattern, pattern_for_threat
from app.security.threats import generate_threats

_PATH_CONFIDENCE = 0.55
_INFERRED_CONFIDENCE = 0.4
_UNESTIMATED_FEASIBILITY = 0.0


def generate_attack_trees(model: CanonicalModel) -> list[AttackTree]:
    surfaces = model.attack_surfaces or detect_attack_surfaces(model)
    working = model if model.attack_surfaces else model.model_copy(update={"attack_surfaces": surfaces})
    threats = list(working.threats) if working.threats else generate_threats(working)
    trees: list[AttackTree] = []
    seen_ids: set[str] = set()
    for threat in threats:
        if threat.id in seen_ids:
            continue
        seen_ids.add(threat.id)
        trees.append(_tree_for_threat(working, threat))
    return trees


def _tree_for_threat(model: CanonicalModel, threat: Threat) -> AttackTree:
    label = _label(model, threat)
    pattern = pattern_for_threat(threat, label)
    root_id = f"node_{threat.id}_root"
    children: list[AttackTreeNode] = []
    child_ids: list[str] = []
    for index, spec in enumerate(pattern.children, start=1):
        node_id = f"node_{threat.id}_{index}"
        child_ids.append(node_id)
        children.append(
            AttackTreeNode(
                id=node_id,
                type=spec.node_type,
                text=spec.text,
                logic=None,
                children=[],
                evidence=list(threat.evidence),
                confidence=_INFERRED_CONFIDENCE if spec.inferred else _PATH_CONFIDENCE,
            )
        )
    root = AttackTreeNode(
        id=root_id,
        type=AttackNodeType.goal,
        text=pattern.goal,
        logic=pattern.logic,
        children=child_ids,
        evidence=list(threat.evidence),
        confidence=_PATH_CONFIDENCE,
    )
    return AttackTree(
        id=f"tree_{threat.id}",
        root_goal=root_id,
        threat=threat.id,
        nodes=[root, *children],
        feasibility_score=_UNESTIMATED_FEASIBILITY,
        confidence=_PATH_CONFIDENCE,
    )


def _label(model: CanonicalModel, threat: Threat) -> str:
    if threat.attack_surface:
        for surface in model.attack_surfaces:
            if surface.id == threat.attack_surface:
                return surface.protocol or surface.name
    return threat.target
