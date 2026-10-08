from pydantic import BaseModel, Field

from app.model.enums import ExtractionMethod, SourceType


class EvidenceLocation(BaseModel):
    line_start: int | None = None
    line_end: int | None = None
    column_start: int | None = None
    column_end: int | None = None


class Evidence(BaseModel):
    id: str = Field(min_length=1)
    source_type: SourceType
    artifact: str
    location: EvidenceLocation | None = None
    excerpt: str | None = None
    extraction_method: ExtractionMethod
    confidence: float = Field(ge=0.0, le=1.0)
