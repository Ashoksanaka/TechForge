from __future__ import annotations

import re

from app.extraction.mermaid.models import ArchitectureIR, ParsedEdge, ParsedNode

IDENT = r"[A-Za-z][A-Za-z0-9_\-]*"

_FLOWCHART_SUPPORTED = re.compile(r"^flowchart\s+(LR|TD|TB)\s*$")
_FLOWCHART_ANY = re.compile(r"^flowchart\b(?:\s+(\S+))?")
_OTHER_DIAGRAM = re.compile(
    r"^(graph|sequenceDiagram|classDiagram|stateDiagram(?:-v2)?|erDiagram|"
    r"journey|gantt|pie|gitGraph|mindmap|timeline|sankey-beta)\b"
)
_SUBGRAPH = re.compile(r"^subgraph\b")
_END = re.compile(r"^end\s*$")
_CLASSDEF = re.compile(r"^classDef\b")
_CLASS_SUFFIX = re.compile(r"^(.*):::(.+)$")
_BARE_IDENT = re.compile(rf"^({IDENT})$")
_EDGE_OPERATOR = re.compile(r"-\.->|-->")
_LABELED_EDGE = re.compile(
    rf"^({IDENT})\s+(?:-\.->|-->)\|([^|]+)\|\s+({IDENT})$"
)
_UNLABELED_EDGE = re.compile(rf"^({IDENT})\s+(?:-\.->|-->)\s+({IDENT})$")

# Longest/most specific node wrappers first.
_NODE_SHAPES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(rf"^({IDENT})\(\((.+)\)\)$"), "circle"),
    (re.compile(rf"^({IDENT})\[\[(.+)\]\]$"), "subroutine"),
    (re.compile(rf"^({IDENT})\[\((.+)\)\]$"), "cylinder"),
    (re.compile(rf"^({IDENT})\(\[(.+)\]\)$"), "stadium"),
    (re.compile(rf"^({IDENT})\[(.+)\]$"), "square"),
    (re.compile(rf"^({IDENT})\{{(.+)\}}$"), "diamond"),
)
_LOOKS_LIKE_NODE = re.compile(rf"^({IDENT})[\[\{{(]")


class MermaidParseError(Exception):
    def __init__(
        self,
        message: str,
        *,
        code: str,
        line: int | None = None,
        errors: list[MermaidParseError] | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.line = line
        self.errors = errors or []


def parse_mermaid(text: str) -> ArchitectureIR:
    """Parse a limited Mermaid flowchart subset into Architecture IR."""
    lines = text.splitlines()
    direction: str | None = None
    nodes: dict[str, ParsedNode] = {}
    edges: list[ParsedEdge] = []
    line_errors: list[MermaidParseError] = []
    saw_other_diagram = False
    other_diagram_line: int | None = None
    other_diagram_name: str | None = None

    for line_no, raw in enumerate(lines, start=1):
        stripped = _strip_comment(raw)
        if not stripped:
            continue

        flowchart = _FLOWCHART_SUPPORTED.match(stripped)
        if flowchart:
            if direction is None:
                direction = flowchart.group(1)
            continue

        flowchart_any = _FLOWCHART_ANY.match(stripped)
        if flowchart_any:
            token = flowchart_any.group(1) or ""
            line_errors.append(
                MermaidParseError(
                    f"Unsupported diagram declaration '{stripped}' on line {line_no}",
                    code="unsupported_diagram",
                    line=line_no,
                )
            )
            if direction is None:
                saw_other_diagram = True
                other_diagram_line = line_no
                other_diagram_name = token or stripped
            continue

        other = _OTHER_DIAGRAM.match(stripped)
        if other:
            saw_other_diagram = True
            other_diagram_line = line_no
            other_diagram_name = other.group(1)
            line_errors.append(
                MermaidParseError(
                    f"Unsupported diagram declaration '{other.group(1)}' on line {line_no}",
                    code="unsupported_diagram",
                    line=line_no,
                )
            )
            continue

        if _SUBGRAPH.match(stripped) or _END.match(stripped) or _CLASSDEF.match(stripped):
            continue

        core, classes = _split_classes(stripped)
        if not core:
            line_errors.append(
                MermaidParseError(
                    f"Malformed node syntax on line {line_no}: {stripped}",
                    code="malformed_node",
                    line=line_no,
                )
            )
            continue

        if _EDGE_OPERATOR.search(core):
            edge = _parse_edge(core, line_no)
            if edge is None:
                line_errors.append(
                    MermaidParseError(
                        f"Malformed edge syntax on line {line_no}: {stripped}",
                        code="malformed_edge",
                        line=line_no,
                    )
                )
                continue
            edges.append(edge)
            _ensure_node(nodes, edge.source, line_no, implicit=True)
            _ensure_node(nodes, edge.destination, line_no, implicit=True)
            continue

        node = _parse_node(core, line_no, classes)
        if node is not None:
            _store_node(nodes, node, implicit=False)
            continue

        if _LOOKS_LIKE_NODE.match(core):
            line_errors.append(
                MermaidParseError(
                    f"Malformed node syntax on line {line_no}: {stripped}",
                    code="malformed_node",
                    line=line_no,
                )
            )
            continue

        line_errors.append(
            MermaidParseError(
                f"Malformed node syntax on line {line_no}: {stripped}",
                code="malformed_node",
                line=line_no,
            )
        )

    if direction is None:
        if saw_other_diagram:
            raise MermaidParseError(
                f"Unsupported diagram declaration '{other_diagram_name}' on line {other_diagram_line}",
                code="unsupported_diagram",
                line=other_diagram_line,
                errors=line_errors,
            )
        raise MermaidParseError(
            "Missing flowchart declaration",
            code="missing_flowchart",
            errors=line_errors,
        )

    if line_errors:
        raise MermaidParseError(
            "; ".join(str(err) for err in line_errors),
            code=line_errors[0].code,
            line=line_errors[0].line,
            errors=line_errors,
        )

    return ArchitectureIR(direction=direction, nodes=list(nodes.values()), edges=edges)


def _strip_comment(raw: str) -> str:
    without_comment = raw.split("%%", 1)[0]
    return without_comment.strip()


def _normalize_label(raw: str) -> str:
    label = raw.strip()
    if len(label) >= 2 and label[0] == label[-1] and label[0] in {'"', "'"}:
        return label[1:-1]
    return label


def _split_classes(stripped: str) -> tuple[str, list[str]]:
    match = _CLASS_SUFFIX.match(stripped)
    if not match:
        return stripped, []
    core = match.group(1).strip()
    classes = [part.strip() for part in match.group(2).split(",") if part.strip()]
    return core, classes


def _parse_node(stripped: str, line_no: int, classes: list[str] | None = None) -> ParsedNode | None:
    attached = list(classes or [])
    for pattern, shape in _NODE_SHAPES:
        match = pattern.match(stripped)
        if match:
            return ParsedNode(
                id=match.group(1),
                label=_normalize_label(match.group(2)),
                shape=shape,
                classes=attached,
                line_start=line_no,
                line_end=line_no,
            )
    bare = _BARE_IDENT.match(stripped)
    if bare:
        node_id = bare.group(1)
        return ParsedNode(
            id=node_id,
            label=node_id,
            shape="unknown",
            classes=attached,
            line_start=line_no,
            line_end=line_no,
        )
    return None


def _parse_edge(stripped: str, line_no: int) -> ParsedEdge | None:
    labeled = _LABELED_EDGE.match(stripped)
    if labeled:
        return ParsedEdge(
            source=labeled.group(1),
            destination=labeled.group(3),
            label=labeled.group(2).strip(),
            line_start=line_no,
            line_end=line_no,
        )
    unlabeled = _UNLABELED_EDGE.match(stripped)
    if unlabeled:
        return ParsedEdge(
            source=unlabeled.group(1),
            destination=unlabeled.group(2),
            label=None,
            line_start=line_no,
            line_end=line_no,
        )
    return None


def _ensure_node(
    nodes: dict[str, ParsedNode], node_id: str, line_no: int, *, implicit: bool
) -> None:
    if implicit:
        if node_id not in nodes:
            nodes[node_id] = ParsedNode(
                id=node_id,
                label=node_id,
                shape="unknown",
                line_start=line_no,
                line_end=line_no,
            )
        return
    raise AssertionError("explicit nodes should use _store_node")


def _store_node(nodes: dict[str, ParsedNode], node: ParsedNode, *, implicit: bool) -> None:
    existing = nodes.get(node.id)
    if existing is None:
        nodes[node.id] = node
        return
    merged = list(dict.fromkeys([*existing.classes, *node.classes]))
    if implicit:
        return
    if node.shape == "unknown" and node.label == node.id and existing.shape != "unknown":
        nodes[node.id] = existing.model_copy(update={"classes": merged})
        return
    if existing.shape == "unknown":
        nodes[node.id] = node.model_copy(update={"classes": merged})
        return
    nodes[node.id] = existing.model_copy(update={"classes": merged})
