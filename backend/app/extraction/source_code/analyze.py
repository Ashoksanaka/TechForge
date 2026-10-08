"""Public source-code analysis entry point."""

from pathlib import Path

from app.extraction.source_code.extractor import extract_source_tree
from app.extraction.source_code.models import SourceCodeIR

__all__ = ["extract_source_tree", "SourceCodeIR"]


def analyze_source_tree(root: str | Path) -> SourceCodeIR:
    return extract_source_tree(Path(root))
