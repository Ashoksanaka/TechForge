"""Deterministic Mermaid flowchart parser (syntax only).

Node class annotations (`:::name`) are preserved on ParsedNode.classes.
classDef style lines are ignored. Security meaning is applied later by the
semantic builder's closed vocabulary, not by this parser.
"""

from app.extraction.mermaid.models import ArchitectureIR, ParsedEdge, ParsedNode
from app.extraction.mermaid.parser import MermaidParseError, parse_mermaid

__all__ = [
    "ArchitectureIR",
    "MermaidParseError",
    "ParsedEdge",
    "ParsedNode",
    "parse_mermaid",
]
