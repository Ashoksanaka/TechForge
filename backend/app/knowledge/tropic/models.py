from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field, field_validator


class TropicProvenance(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_file: str = Field(min_length=1)
    record_id: str = Field(min_length=1)
    catalog: str = Field(min_length=1)
    source_type: str = "tropic_ad"


class TropicDefense(BaseModel):
    model_config = ConfigDict(extra="forbid")

    policy: str = Field(min_length=1)
    mechanisms: list[str] = Field(default_factory=list)


class TropicAdRecord(BaseModel):
    """External TROPIC AD knowledge. Not a CanonicalModel Threat."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1)
    attack: str = Field(min_length=1)
    defenses: list[TropicDefense] = Field(default_factory=list)
    surface_labels: list[str]
    vector_labels: list[str]
    attacker_models: list[str]
    tags: list[str]
    cve: list[str] = Field(default_factory=list)
    cwe: list[str] = Field(default_factory=list)
    capec: list[str] = Field(default_factory=list)
    risk: float | None = None
    year: int | None = None
    pids: list[str] = Field(default_factory=list)
    tids: list[str] = Field(default_factory=list)
    provenance: TropicProvenance

    @field_validator("pids", "tids")
    @classmethod
    def _sorted_unique(cls, values: list[str]) -> list[str]:
        return sorted(dict.fromkeys(values))


class Emb3dObjectRef(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1)
    object_type: str = Field(min_length=1)
    name: str = Field(min_length=1)
    description: str | None = None


class TropicOverlayStats(BaseModel):
    model_config = ConfigDict(extra="forbid")

    total_ad_records: int
    records_with_pid: int
    records_with_tid: int
    unique_pids: int
    unique_tids: int
    missing_pids: int
    missing_tids: int
    records_with_cve: int
    records_with_cwe: int
    records_with_capec: int
