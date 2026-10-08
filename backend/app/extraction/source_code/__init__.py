"""C/C++ source-code IR extraction and deterministic analysis (Tasks 1.79–1.81)."""

from app.extraction.source_code.analyze import analyze_source_tree
from app.extraction.source_code.canonical import build_source_code_canonical_model
from app.extraction.source_code.extractor import extract_source_tree
from app.extraction.source_code.models import SourceCodeIR
from app.extraction.source_code.pipeline import (
    SourceCodeAnalysisResult,
    analyze_source_code,
    overlapping_concepts,
)

__all__ = [
    "SourceCodeIR",
    "SourceCodeAnalysisResult",
    "analyze_source_code",
    "analyze_source_tree",
    "build_source_code_canonical_model",
    "extract_source_tree",
    "overlapping_concepts",
]
