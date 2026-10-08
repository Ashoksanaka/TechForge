import pytest
from pydantic import ValidationError

from app.model.enums import ExtractionMethod, SourceType
from app.model.evidence import Evidence


def test_evidence_confidence_accepts_bounds() -> None:
    low = Evidence(
        id="e1",
        source_type=SourceType.architecture,
        artifact="diagram.mmd",
        extraction_method=ExtractionMethod.parser,
        confidence=0.0,
    )
    high = Evidence(
        id="e2",
        source_type=SourceType.architecture,
        artifact="diagram.mmd",
        extraction_method=ExtractionMethod.parser,
        confidence=1.0,
    )
    assert low.confidence == 0.0
    assert high.confidence == 1.0


def test_evidence_confidence_below_zero_rejected() -> None:
    with pytest.raises(ValidationError):
        Evidence(
            id="e1",
            source_type=SourceType.architecture,
            artifact="diagram.mmd",
            extraction_method=ExtractionMethod.parser,
            confidence=-0.1,
        )


def test_evidence_confidence_above_one_rejected() -> None:
    with pytest.raises(ValidationError):
        Evidence(
            id="e1",
            source_type=SourceType.architecture,
            artifact="diagram.mmd",
            extraction_method=ExtractionMethod.parser,
            confidence=1.1,
        )


def test_empty_evidence_id_rejected() -> None:
    with pytest.raises(ValidationError):
        Evidence(
            id="",
            source_type=SourceType.architecture,
            artifact="diagram.mmd",
            extraction_method=ExtractionMethod.parser,
            confidence=0.5,
        )
