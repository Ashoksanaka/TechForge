from __future__ import annotations

import re

from app.ai.schemas import AIAttackPathProposal, AITestProposal, AIThreatProposal
from app.model.enums import AttackNodeType, Criticality, TestStatus, ThreatStatus
from app.model.threats import AttackTree, AttackTreeNode, SecurityTest, Threat

_STOP = {
    "a",
    "an",
    "the",
    "of",
    "on",
    "in",
    "to",
    "for",
    "and",
    "or",
    "with",
    "from",
    "by",
    "candidate",
    "threat",
    "may",
    "can",
}

_SYNONYMS = {
    "tampering": "tamper",
    "tamper": "tamper",
    "modification": "tamper",
    "modified": "tamper",
    "modify": "tamper",
    "traffic": "message",
    "messages": "message",
    "message": "message",
    "packets": "message",
    "packet": "message",
    "spoofing": "spoof",
    "impersonate": "spoof",
    "authentication": "auth",
    "authenticated": "auth",
    "identity": "auth",
    "confidentiality": "encrypt",
    "encryption": "encrypt",
    "encrypted": "encrypt",
    "disclosure": "encrypt",
    "denial": "dos",
    "flood": "dos",
    "availability": "dos",
}


def tokenize(text: str) -> set[str]:
    words = re.findall(r"[a-z0-9]+", text.lower())
    tokens: set[str] = set()
    for word in words:
        if word in _STOP or len(word) < 2:
            continue
        tokens.add(_SYNONYMS.get(word, word))
    return tokens


def jaccard(left: set[str], right: set[str]) -> float:
    if not left or not right:
        return 0.0
    return len(left & right) / len(left | right)


def similar_tokens(left: set[str], right: set[str], threshold: float = 0.5) -> bool:
    if len(left) >= 2 and left <= right:
        return True
    if len(right) >= 2 and right <= left:
        return True
    return jaccard(left, right) >= threshold


def is_duplicate_threat(proposal: AIThreatProposal, baseline: Threat) -> bool:
    if proposal.framework != baseline.framework or proposal.category != baseline.category:
        return False
    if proposal.target != baseline.target:
        return False
    if proposal.attack_surface and baseline.attack_surface and proposal.attack_surface != baseline.attack_surface:
        return False
    title_p = tokenize(proposal.title)
    title_b = tokenize(baseline.title)
    if similar_tokens(title_p, title_b):
        return True
    combined_p = title_p | tokenize(proposal.description)
    combined_b = title_b | tokenize(baseline.description)
    return similar_tokens(combined_p, combined_b)


def is_duplicate_test(proposal: AITestProposal, baseline: SecurityTest) -> bool:
    if proposal.threat != baseline.threat or proposal.type != baseline.type or proposal.target != baseline.target:
        return False
    return similar_tokens(tokenize(proposal.objective), tokenize(baseline.objective))


def is_duplicate_path(proposal: AIAttackPathProposal, tree: AttackTree) -> bool:
    if proposal.threat != tree.threat:
        return False
    goal = tokenize(proposal.goal)
    for node in tree.nodes:
        if similar_tokens(goal, tokenize(node.text)):
            return True
    return False


def threat_from_proposal(proposal: AIThreatProposal) -> Threat:
    return Threat(
        id="_ai_peer",
        framework=proposal.framework,
        category=proposal.category,
        title=proposal.title,
        description=proposal.description,
        target=proposal.target,
        attack_surface=proposal.attack_surface,
        severity=Criticality.unknown,
        confidence=proposal.confidence,
        status=ThreatStatus.candidate,
    )


def tree_from_path_proposal(proposal: AIAttackPathProposal) -> AttackTree:
    return AttackTree(
        id="_ai_peer",
        root_goal=proposal.goal,
        threat=proposal.threat,
        nodes=[
            AttackTreeNode(
                id="_ai_peer_goal",
                type=AttackNodeType.goal,
                text=proposal.goal,
                confidence=0.0,
            )
        ],
        feasibility_score=0.0,
        confidence=0.0,
    )


def test_from_proposal(proposal: AITestProposal) -> SecurityTest:
    return SecurityTest(
        id="_ai_peer",
        threat=proposal.threat,
        type=proposal.type,
        target=proposal.target,
        objective=proposal.objective,
        expected_behavior=proposal.expected_behavior,
        status=TestStatus.not_run,
    )


def unique_additive_threat_count(proposals: list[AIThreatProposal], baseline: list[Threat]) -> int:
    unique: list[AIThreatProposal] = []
    for item in proposals:
        if any(is_duplicate_threat(item, threat) for threat in baseline):
            continue
        if any(is_duplicate_threat(item, threat_from_proposal(prev)) for prev in unique):
            continue
        unique.append(item)
    return len(unique)


def unique_additive_path_count(proposals: list[AIAttackPathProposal], baseline: list[AttackTree]) -> int:
    unique: list[AIAttackPathProposal] = []
    for item in proposals:
        if any(is_duplicate_path(item, tree) for tree in baseline):
            continue
        if any(is_duplicate_path(item, tree_from_path_proposal(prev)) for prev in unique):
            continue
        unique.append(item)
    return len(unique)


def unique_additive_test_count(proposals: list[AITestProposal], baseline: list[SecurityTest]) -> int:
    unique: list[AITestProposal] = []
    for item in proposals:
        if any(is_duplicate_test(item, test) for test in baseline):
            continue
        if any(is_duplicate_test(item, test_from_proposal(prev)) for prev in unique):
            continue
        unique.append(item)
    return len(unique)
