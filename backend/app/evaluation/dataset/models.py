from pydantic import BaseModel, ConfigDict, Field


class DatasetScenario(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1)
    name: str
    description: str
    architecture_file: str
    expected_concepts: list[tuple[str, ...]]
    expected_attack_surfaces: list[str] = Field(default_factory=list)
    expected_security_properties: list[str] = Field(default_factory=list)
    notes: str = ""
