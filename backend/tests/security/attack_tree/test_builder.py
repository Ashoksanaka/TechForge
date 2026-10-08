from app.model.canonical import CanonicalModel, System
from app.model.entities import AttackSurface, Component
from app.model.enums import (
    AttackNodeType,
    ComponentType,
    Criticality,
    ExposureLevel,
    ExtractionMethod,
    InterfaceType,
    LogicType,
    PrivilegeLevel,
    SecurityStatus,
    SourceType,
    ThreatFramework,
    ThreatStatus,
    TrustLevel,
)
from app.model.evidence import Evidence, EvidenceLocation
from app.model.threats import Threat
from app.security.attack_tree import generate_attack_trees


def _threat(**kwargs) -> Threat:
    values = dict(
        id="thr_STRIDE_S_c1",
        framework=ThreatFramework.STRIDE,
        category="Spoofing",
        title="Spoofing candidate on MQTT",
        description="candidate",
        target="c1",
        attack_surface="as_AS-001_if1",
        severity=Criticality.unknown,
        confidence=0.6,
        status=ThreatStatus.candidate,
        evidence=["e1"],
    )
    values.update(kwargs)
    return Threat(**values)


def _model(threats: list[Threat], **kwargs) -> CanonicalModel:
    data = dict(
        system=System(id="system", name="t", version="1"),
        components=[
            Component(
                id="c1",
                name="MQTT Service",
                type=ComponentType.service,
                privilege_level=PrivilegeLevel.unknown,
                trust_level=TrustLevel.unknown,
                evidence=["e1"],
            )
        ],
        attack_surfaces=[
            AttackSurface(
                id="as_AS-001_if1",
                name="MQTT Service",
                category=InterfaceType.network,
                interface="if1",
                component="c1",
                exposure=ExposureLevel.external,
                protocol="MQTT",
                authentication=SecurityStatus.unknown,
                encryption=SecurityStatus.unknown,
                input=True,
                output=False,
                evidence=["e1"],
                confidence=0.7,
            )
        ],
        threats=threats,
        evidence=[
            Evidence(
                id="e1",
                source_type=SourceType.architecture,
                artifact="t.mmd",
                location=EvidenceLocation(line_start=2, line_end=2),
                extraction_method=ExtractionMethod.parser,
                confidence=0.8,
            )
        ],
    )
    data.update(kwargs)
    return CanonicalModel(**data)


def test_one_tree_generated_for_a_valid_threat() -> None:
    trees = generate_attack_trees(_model([_threat()]))
    assert len(trees) == 1
    assert trees[0].id == "tree_thr_STRIDE_S_c1"
    assert trees[0].threat == "thr_STRIDE_S_c1"


def test_root_node_is_goal_and_corresponds_to_threat() -> None:
    tree = generate_attack_trees(_model([_threat()]))[0]
    root = next(node for node in tree.nodes if node.id == tree.root_goal)
    assert root.type is AttackNodeType.goal
    assert "Impersonate" in root.text
    assert "MQTT" in root.text
    assert root.children
    assert 2 <= len(root.children) <= 5
    assert len(tree.nodes) - 1 <= 5


def test_threat_link_is_preserved() -> None:
    threat = _threat()
    tree = generate_attack_trees(_model([threat]))[0]
    assert tree.threat == threat.id


def test_duplicate_threat_ids_do_not_duplicate_trees() -> None:
    threat = _threat()
    trees = generate_attack_trees(_model([threat, threat]))
    assert len(trees) == 1


def test_elevation_tree_only_for_elevation_threat() -> None:
    trees = generate_attack_trees(_model([_threat()]))
    texts = " ".join(node.text.lower() for node in trees[0].nodes)
    assert "privilege boundary" not in texts

    eop = _threat(
        id="thr_STRIDE_E_c1",
        category="Elevation of Privilege",
        title="Elevation",
    )
    tree = generate_attack_trees(_model([eop]))[0]
    root = next(node for node in tree.nodes if node.id == tree.root_goal)
    assert root.logic is LogicType.AND
    assert any("privileged" in node.text.lower() for node in tree.nodes)


def test_evidence_is_preserved() -> None:
    tree = generate_attack_trees(_model([_threat()]))[0]
    assert tree.nodes[0].evidence == ["e1"]
    assert all(node.evidence == ["e1"] for node in tree.nodes)


def test_ids_are_deterministic() -> None:
    model = _model([_threat()])
    first = [tree.id for tree in generate_attack_trees(model)]
    second = [tree.id for tree in generate_attack_trees(model)]
    assert first == second


def test_unknown_does_not_become_unsupported_prerequisite() -> None:
    tree = generate_attack_trees(_model([_threat()]))[0]
    blob = " ".join(node.text.lower() for node in tree.nodes)
    assert "unencrypted" not in blob
    assert "jtag is enabled" not in blob
    assert tree.feasibility_score == 0.0


def test_tree_depth_remains_bounded() -> None:
    tree = generate_attack_trees(_model([_threat()]))[0]
    root = next(node for node in tree.nodes if node.id == tree.root_goal)
    assert all(node.children == [] for node in tree.nodes if node.id != root.id)
    assert len(tree.nodes) <= 6
