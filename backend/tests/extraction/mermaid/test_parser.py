import pytest

from app.extraction.mermaid import MermaidParseError, parse_mermaid


def test_flowchart_lr_is_accepted() -> None:
    ir = parse_mermaid("flowchart LR\nA[Gateway]")
    assert ir.direction == "LR"
    assert ir.nodes[0].id == "A"


def test_flowchart_td_is_accepted() -> None:
    ir = parse_mermaid("flowchart TD\nA[Gateway]")
    assert ir.direction == "TD"


def test_flowchart_tb_is_accepted() -> None:
    ir = parse_mermaid("flowchart TB\nA[Gateway]")
    assert ir.direction == "TB"


def test_unsupported_diagram_type_is_rejected() -> None:
    with pytest.raises(MermaidParseError) as exc_info:
        parse_mermaid("sequenceDiagram\nA->>B: hi")
    assert exc_info.value.code == "unsupported_diagram"
    assert exc_info.value.line == 1
    assert "line 1" in str(exc_info.value)


def test_unsupported_flowchart_direction_is_rejected() -> None:
    with pytest.raises(MermaidParseError) as exc_info:
        parse_mermaid("flowchart RL\nA[Gateway]")
    assert exc_info.value.code == "unsupported_diagram"
    assert exc_info.value.line == 1


def test_missing_flowchart_is_rejected() -> None:
    with pytest.raises(MermaidParseError) as exc_info:
        parse_mermaid("A[Gateway]\nB[Cloud]")
    assert exc_info.value.code == "missing_flowchart"


def test_basic_node_parses() -> None:
    ir = parse_mermaid("flowchart LR\nA[Gateway]")
    node = ir.nodes[0]
    assert node.id == "A"
    assert node.label == "Gateway"
    assert node.line_start == 2
    assert node.line_end == 2


def test_square_node_shape_parses() -> None:
    ir = parse_mermaid("flowchart LR\nA[Gateway]")
    assert ir.nodes[0].shape == "square"


def test_circular_node_shape_parses() -> None:
    ir = parse_mermaid("flowchart LR\nC((Firmware Flash))")
    node = ir.nodes[0]
    assert node.id == "C"
    assert node.label == "Firmware Flash"
    assert node.shape == "circle"


def test_decision_node_shape_parses() -> None:
    ir = parse_mermaid("flowchart LR\nD{Authentication}")
    node = ir.nodes[0]
    assert node.id == "D"
    assert node.label == "Authentication"
    assert node.shape == "diamond"


def test_stadium_cylinder_and_subroutine_shapes() -> None:
    ir = parse_mermaid(
        "flowchart LR\n"
        "A([rounded])\n"
        "B[[sub]]\n"
        "C[(disk)]\n"
    )
    shapes = {node.id: node.shape for node in ir.nodes}
    assert shapes == {"A": "stadium", "B": "subroutine", "C": "cylinder"}


def test_labeled_edge_parses() -> None:
    ir = parse_mermaid("flowchart LR\nA[Cloud]\nB[MQTT]\nA -->|MQTT| B")
    edge = ir.edges[0]
    assert edge.source == "A"
    assert edge.destination == "B"
    assert edge.label == "MQTT"


def test_unlabeled_edge_parses() -> None:
    ir = parse_mermaid("flowchart LR\nA --> B")
    edge = ir.edges[0]
    assert edge.source == "A"
    assert edge.destination == "B"
    assert edge.label is None


def test_dotted_edge_parses() -> None:
    ir = parse_mermaid("flowchart LR\nA -.-> B")
    edge = ir.edges[0]
    assert edge.source == "A"
    assert edge.destination == "B"
    assert edge.label is None


def test_dotted_labeled_edge_parses() -> None:
    ir = parse_mermaid("flowchart LR\nA -.->|Debug| B")
    edge = ir.edges[0]
    assert edge.source == "A"
    assert edge.destination == "B"
    assert edge.label == "Debug"


def test_nodes_are_deduplicated() -> None:
    ir = parse_mermaid("flowchart LR\nA[Gateway]\nA --> B\nC --> A")
    ids = [node.id for node in ir.nodes]
    assert ids.count("A") == 1
    assert set(ids) == {"A", "B", "C"}


def test_implicit_nodes_are_created_for_edge_only_ids() -> None:
    ir = parse_mermaid("flowchart LR\nA --> B")
    nodes = {node.id: node for node in ir.nodes}
    assert nodes["A"].label == "A"
    assert nodes["A"].shape == "unknown"
    assert nodes["B"].label == "B"
    assert nodes["B"].shape == "unknown"
    assert nodes["A"].line_start == 2
    assert nodes["B"].line_end == 2


def test_explicit_node_declaration_overrides_implicit_node() -> None:
    ir = parse_mermaid("flowchart LR\nA --> B\nA[Gateway]")
    node = next(item for item in ir.nodes if item.id == "A")
    assert node.label == "Gateway"
    assert node.shape == "square"
    assert node.line_start == 3


def test_line_numbers_are_preserved() -> None:
    text = "flowchart LR\nA[Cloud]\nB[Gateway]\nA -->|MQTT| B"
    ir = parse_mermaid(text)
    nodes = {node.id: node for node in ir.nodes}
    assert nodes["A"].line_start == 2
    assert nodes["B"].line_start == 3
    assert ir.edges[0].line_start == 4
    assert ir.edges[0].line_end == 4


def test_blank_lines_do_not_affect_original_line_numbers() -> None:
    text = "flowchart LR\n\nA[Cloud]\n"
    ir = parse_mermaid(text)
    assert ir.nodes[0].line_start == 3
    assert ir.nodes[0].line_end == 3


def test_comments_are_ignored() -> None:
    text = "flowchart LR\n%% this is a comment\nA[Cloud]\nB --> C %% inline"
    ir = parse_mermaid(text)
    ids = {node.id for node in ir.nodes}
    assert "this" not in ids
    assert ids == {"A", "B", "C"}
    assert ir.nodes[0].line_start == 3


def test_simple_subgraph_does_not_produce_fake_subgraph_or_end_nodes() -> None:
    text = (
        "flowchart LR\n"
        'subgraph Gateway["Embedded Gateway"]\n'
        "    MQTT[MQTT Service]\n"
        "end\n"
    )
    ir = parse_mermaid(text)
    ids = {node.id for node in ir.nodes}
    assert "subgraph" not in ids
    assert "end" not in ids
    assert "Gateway" not in ids
    assert ids == {"MQTT"}
    assert ir.nodes[0].label == "MQTT Service"


def test_malformed_node_reports_line_number() -> None:
    with pytest.raises(MermaidParseError) as exc_info:
        parse_mermaid("flowchart LR\nA[Cloud")
    assert exc_info.value.code == "malformed_node"
    assert exc_info.value.line == 2
    assert "line 2" in str(exc_info.value)


def test_malformed_edge_reports_line_number() -> None:
    with pytest.raises(MermaidParseError) as exc_info:
        parse_mermaid("flowchart LR\nA -->")
    assert exc_info.value.code == "malformed_edge"
    assert exc_info.value.line == 2
    assert "line 2" in str(exc_info.value)


def test_class_annotation_on_node_line() -> None:
    ir = parse_mermaid("flowchart LR\nUpdate[HTTPS Firmware Update]:::auth_required")
    assert ir.nodes[0].id == "Update"
    assert ir.nodes[0].label == "HTTPS Firmware Update"
    assert ir.nodes[0].classes == ["auth_required"]


def test_class_annotation_on_follow_up_line() -> None:
    ir = parse_mermaid("flowchart LR\nUpdate[HTTPS Firmware Update]\nUpdate:::auth_required")
    assert ir.nodes[0].id == "Update"
    assert ir.nodes[0].label == "HTTPS Firmware Update"
    assert ir.nodes[0].shape == "square"
    assert ir.nodes[0].classes == ["auth_required"]


def test_classdef_lines_are_ignored() -> None:
    ir = parse_mermaid(
        "flowchart LR\n"
        "classDef auth_required fill:#f96\n"
        "A[Gateway]\n"
    )
    assert ir.nodes[0].id == "A"
    assert ir.nodes[0].classes == []


def test_unlabeled_diagrams_have_empty_classes() -> None:
    ir = parse_mermaid("flowchart LR\nA[Gateway]\nB --> C")
    assert all(node.classes == [] for node in ir.nodes)


def test_comma_separated_classes() -> None:
    ir = parse_mermaid("flowchart LR\nFlash[(Firmware Flash)]:::encryption_required,extra")
    assert ir.nodes[0].classes == ["encryption_required", "extra"]


def test_malformed_line_does_not_prevent_detecting_later_errors() -> None:
    with pytest.raises(MermaidParseError) as exc_info:
        parse_mermaid("flowchart LR\nA[Cloud\nB -->")
    assert len(exc_info.value.errors) == 2
    assert {err.code for err in exc_info.value.errors} == {
        "malformed_node",
        "malformed_edge",
    }
