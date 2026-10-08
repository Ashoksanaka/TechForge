from pydantic import BaseModel, Field

from app.model.enums import (
    ComponentType,
    Criticality,
    ExposureLevel,
    FlowDirection,
    InterfaceType,
    PrivilegeLevel,
    SecurityStatus,
    TrustBoundaryType,
    TrustLevel,
)


class Component(BaseModel):
    id: str = Field(min_length=1)
    name: str
    type: ComponentType
    technology: str | None = None
    privilege_level: PrivilegeLevel
    trust_level: TrustLevel
    interfaces: list[str] = Field(default_factory=list)
    assets: list[str] = Field(default_factory=list)
    evidence: list[str] = Field(default_factory=list)


class ExternalEntity(BaseModel):
    id: str = Field(min_length=1)
    name: str
    type: ComponentType
    trust_level: TrustLevel
    evidence: list[str] = Field(default_factory=list)


class Interface(BaseModel):
    id: str = Field(min_length=1)
    name: str
    type: InterfaceType
    protocol: str | None = None
    port: int | None = None
    encrypted: SecurityStatus
    authenticated: SecurityStatus
    exposure: ExposureLevel
    component: str
    evidence: list[str] = Field(default_factory=list)


class DataFlow(BaseModel):
    id: str = Field(min_length=1)
    source: str
    destination: str
    interface: str | None = None
    protocol: str | None = None
    data: str | None = None
    direction: FlowDirection
    crosses_trust_boundary: bool
    evidence: list[str] = Field(default_factory=list)


class DataStore(BaseModel):
    id: str = Field(min_length=1)
    name: str
    type: str
    component: str
    contains: list[str] = Field(default_factory=list)
    encrypted: SecurityStatus
    accessible_by: list[str] = Field(default_factory=list)
    evidence: list[str] = Field(default_factory=list)


class Asset(BaseModel):
    id: str = Field(min_length=1)
    name: str
    type: str
    criticality: Criticality
    owner: str | None = None
    evidence: list[str] = Field(default_factory=list)


class TrustBoundary(BaseModel):
    id: str = Field(min_length=1)
    name: str
    type: TrustBoundaryType
    between: list[str] = Field(default_factory=list)
    evidence: list[str] = Field(default_factory=list)


class SecurityProperty(BaseModel):
    id: str = Field(min_length=1)
    name: str
    target: str
    value: str
    evidence: list[str] = Field(default_factory=list)
    confidence: float = Field(ge=0.0, le=1.0)


class AttackSurface(BaseModel):
    id: str = Field(min_length=1)
    name: str
    category: InterfaceType
    interface: str | None = None
    component: str
    exposure: ExposureLevel
    trust_boundary: str | None = None
    protocol: str | None = None
    authentication: SecurityStatus
    encryption: SecurityStatus
    input: bool
    output: bool
    assets_accessible: list[str] = Field(default_factory=list)
    evidence: list[str] = Field(default_factory=list)
    confidence: float = Field(ge=0.0, le=1.0)
