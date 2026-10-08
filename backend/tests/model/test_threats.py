from app.model.enums import (
    AttackNodeType,
    Criticality,
    LogicType,
    TestStatus,
    TestType,
    ThreatFramework,
    ThreatStatus,
)
from app.model.threats import AttackTree, AttackTreeNode, SecurityTest, TestResult, Threat


def test_threat_can_be_created() -> None:
    threat = Threat(
        id="t1",
        framework=ThreatFramework.STRIDE,
        category="Tampering",
        title="Tamper UART input",
        description="An attacker injects commands over UART.",
        target="c1",
        severity=Criticality.high,
        confidence=0.6,
        status=ThreatStatus.candidate,
    )
    assert threat.framework is ThreatFramework.STRIDE
    assert threat.mitigations == []


def test_attack_tree_can_be_created() -> None:
    node = AttackTreeNode(
        id="n1",
        type=AttackNodeType.goal,
        text="Gain unauthorized firmware access",
        logic=LogicType.OR,
        confidence=0.5,
    )
    tree = AttackTree(
        id="at1",
        root_goal="n1",
        threat="t1",
        nodes=[node],
        feasibility_score=0.4,
        confidence=0.5,
    )
    assert tree.nodes[0].id == "n1"
    assert tree.feasibility_score == 0.4


def test_security_test_can_be_created() -> None:
    test = SecurityTest(
        id="st1",
        threat="t1",
        type=TestType.fuzz,
        target="i1",
        objective="Fuzz UART command parser",
        expected_behavior="Invalid frames are rejected",
        status=TestStatus.not_run,
    )
    assert test.status is TestStatus.not_run
    assert test.inputs == []


def test_test_result_can_be_created() -> None:
    result = TestResult(
        id="tr1",
        test="st1",
        status=TestStatus.not_run,
        coverage=0.0,
    )
    assert result.coverage == 0.0
    assert result.artifacts == []
