from pydantic import BaseModel, Field

from app.model.entities import (
    Asset,
    AttackSurface,
    Component,
    DataFlow,
    DataStore,
    ExternalEntity,
    Interface,
    SecurityProperty,
    TrustBoundary,
)
from app.model.evidence import Evidence
from app.model.threats import AttackTree, SecurityTest, TestResult, Threat


class System(BaseModel):
    id: str = Field(min_length=1)
    name: str
    description: str | None = None
    version: str


class CanonicalModel(BaseModel):
    system: System
    external_entities: list[ExternalEntity] = Field(default_factory=list)
    components: list[Component] = Field(default_factory=list)
    interfaces: list[Interface] = Field(default_factory=list)
    data_flows: list[DataFlow] = Field(default_factory=list)
    data_stores: list[DataStore] = Field(default_factory=list)
    assets: list[Asset] = Field(default_factory=list)
    trust_boundaries: list[TrustBoundary] = Field(default_factory=list)
    security_properties: list[SecurityProperty] = Field(default_factory=list)
    attack_surfaces: list[AttackSurface] = Field(default_factory=list)
    threats: list[Threat] = Field(default_factory=list)
    attack_trees: list[AttackTree] = Field(default_factory=list)
    security_tests: list[SecurityTest] = Field(default_factory=list)
    test_results: list[TestResult] = Field(default_factory=list)
    evidence: list[Evidence] = Field(default_factory=list)
