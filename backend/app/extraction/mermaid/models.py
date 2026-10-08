from pydantic import BaseModel, Field


class ParsedNode(BaseModel):
    id: str = Field(min_length=1)
    label: str
    shape: str | None = None
    classes: list[str] = Field(default_factory=list)
    line_start: int
    line_end: int


class ParsedEdge(BaseModel):
    source: str = Field(min_length=1)
    destination: str = Field(min_length=1)
    label: str | None = None
    line_start: int
    line_end: int


class ArchitectureIR(BaseModel):
    direction: str
    nodes: list[ParsedNode] = Field(default_factory=list)
    edges: list[ParsedEdge] = Field(default_factory=list)
