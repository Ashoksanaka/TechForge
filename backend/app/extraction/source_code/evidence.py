"""Evidence objects for source-code facts."""

from __future__ import annotations

from app.extraction.source_code.ids import evidence_id, normalize_file
from app.extraction.source_code.lexer import MaskedSource, line_at
from app.model.enums import ExtractionMethod, SourceType
from app.model.evidence import Evidence, EvidenceLocation

_CONFIDENCE = 0.7


def make_evidence(artifact: str, source: MaskedSource, line_start: int, line_end: int | None = None) -> Evidence:
    end = line_end or line_start
    excerpts = [line_at(source, line).rstrip() for line in range(line_start, end + 1)]
    excerpt = "\n".join(item for item in excerpts if item).strip()
    if len(excerpt) > 240:
        excerpt = excerpt[:240]
    rel = normalize_file(artifact)
    return Evidence(
        id=evidence_id(rel, line_start, end, excerpt),
        source_type=SourceType.source_code,
        artifact=rel,
        location=EvidenceLocation(line_start=line_start, line_end=end),
        excerpt=excerpt,
        extraction_method=ExtractionMethod.static_analysis,
        confidence=_CONFIDENCE,
    )
