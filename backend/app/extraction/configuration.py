"""Deterministic extractor for an explicit configuration JSON schema.

Configuration extraction currently supports only the explicit configuration
schema defined here. Unsupported configuration formats are not interpreted
automatically.

Absence of a property means unknown, not disabled.
"""

from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.model.canonical import CanonicalModel, System
from app.model.entities import Component, DataStore, Interface
from app.model.enums import (
    ComponentType,
    ExposureLevel,
    ExtractionMethod,
    InterfaceType,
    PrivilegeLevel,
    SecurityStatus,
    SourceType,
    TrustLevel,
)
from app.model.evidence import Evidence

_INTERFACE_SUFFIX = "__interface"
ImplementationKind = Literal["function", "module", "interface", "endpoint", "service", "device"]


class ConfigurationComponent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1)
    privilege_level: PrivilegeLevel | None = None


class ConfigurationInterface(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1)
    protocol: str | None = None
    encrypted: SecurityStatus | None = None
    authenticated: SecurityStatus | None = None
    exposure: ExposureLevel | None = None
    type: InterfaceType | None = None


class ConfigurationDataStore(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1)
    encrypted: SecurityStatus | None = None


class IdentityBinding(BaseModel):
    """Declarative architecture↔implementation identity. Not an alignment result."""

    model_config = ConfigDict(extra="forbid")

    architecture_entity_id: str = Field(min_length=1)
    implementation_entity_id: str = Field(min_length=1)
    id: str = ""
    implementation_kind: ImplementationKind | None = None
    endpoint: str | None = None
    protocol: str | None = None
    port: int | None = Field(default=None, ge=1, le=65535)
    bus: str | None = None
    evidence: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _normalize_identity(self) -> IdentityBinding:
        arch = self.architecture_entity_id.strip()
        impl = self.implementation_entity_id.strip()
        if not arch or not impl:
            raise ValueError("architecture_entity_id and implementation_entity_id must be non-empty")
        self.architecture_entity_id = arch
        self.implementation_entity_id = impl
        if self.id.strip():
            self.id = self.id.strip()
        else:
            self.id = deterministic_binding_id(self)
        if not self.evidence:
            self.evidence = [binding_evidence_id(self.id)]
        return self


class ConfigurationArtifact(BaseModel):
    model_config = ConfigDict(extra="forbid")

    components: list[ConfigurationComponent] = Field(default_factory=list)
    interfaces: list[ConfigurationInterface] = Field(default_factory=list)
    datastores: list[ConfigurationDataStore] = Field(default_factory=list)
    identity_bindings: list[IdentityBinding] = Field(default_factory=list)

    @model_validator(mode="after")
    def _unique_bindings(self) -> ConfigurationArtifact:
        ids = [item.id for item in self.identity_bindings]
        if len(ids) != len(set(ids)):
            raise ValueError("duplicate identity binding ids")
        pairs = [(item.architecture_entity_id, item.implementation_entity_id) for item in self.identity_bindings]
        if len(pairs) != len(set(pairs)):
            raise ValueError("duplicate architecture/implementation identity pairs")
        return self


def deterministic_binding_id(binding: IdentityBinding) -> str:
    parts = [
        binding.architecture_entity_id,
        binding.implementation_entity_id,
        binding.implementation_kind or "",
        binding.endpoint or "",
        binding.protocol or "",
        "" if binding.port is None else str(binding.port),
        binding.bus or "",
    ]
    body = "_".join(_id_token(part) for part in parts if part != "")
    return f"cfg_bind_{body}"


def binding_evidence_id(binding_id: str) -> str:
    return f"cfg_bind_ev_{binding_id}"


def identity_binding_evidence(binding: IdentityBinding, artifact_name: str, index: int) -> Evidence:
    excerpt = (
        f"$.identity_bindings[{index}] "
        f"architecture_entity_id={binding.architecture_entity_id} "
        f"implementation_entity_id={binding.implementation_entity_id}"
    )
    if len(excerpt) > 240:
        excerpt = excerpt[:240]
    return Evidence(
        id=binding.evidence[0] if binding.evidence else binding_evidence_id(binding.id),
        source_type=SourceType.configuration,
        artifact=artifact_name,
        location=None,
        excerpt=excerpt,
        extraction_method=ExtractionMethod.parser,
        confidence=0.8,
    )


def _id_token(value: str) -> str:
    token = re.sub(r"[^A-Za-z0-9_]+", "_", value).strip("_")
    return token or "x"


def build_configuration_model(
    artifact: ConfigurationArtifact,
    artifact_name: str = "observed.json",
) -> CanonicalModel:
    """Map explicit configuration entities into CanonicalModel.

    Identity bindings stay on the configuration artifact. They are not
    CanonicalModel entities. Optional alignment overlay is a separate step.
    """
    snapshot = artifact.model_copy(deep=True)
    evidence_items: list[Evidence] = []
    components: list[Component] = []
    interfaces: list[Interface] = []
    data_stores: list[DataStore] = []

    for item in snapshot.components:
        evidence_id = _evidence(evidence_items, "component", item.id, artifact_name)
        components.append(
            Component(
                id=item.id,
                name=item.id,
                type=ComponentType.software,
                privilege_level=item.privilege_level if item.privilege_level is not None else PrivilegeLevel.unknown,
                trust_level=TrustLevel.unknown,
                evidence=[evidence_id],
            )
        )

    for item in snapshot.interfaces:
        evidence_id = _evidence(evidence_items, "interface", item.id, artifact_name)
        interfaces.append(
            Interface(
                id=item.id,
                name=item.id,
                type=item.type if item.type is not None else InterfaceType.unknown,
                protocol=item.protocol,
                encrypted=item.encrypted if item.encrypted is not None else SecurityStatus.unknown,
                authenticated=item.authenticated if item.authenticated is not None else SecurityStatus.unknown,
                exposure=item.exposure if item.exposure is not None else ExposureLevel.unknown,
                component=_component_ref(item.id),
                evidence=[evidence_id],
            )
        )

    for item in snapshot.datastores:
        evidence_id = _evidence(evidence_items, "datastore", item.id, artifact_name)
        data_stores.append(
            DataStore(
                id=item.id,
                name=item.id,
                type="unspecified",
                component=item.id,
                encrypted=item.encrypted if item.encrypted is not None else SecurityStatus.unknown,
                evidence=[evidence_id],
            )
        )

    return CanonicalModel(
        system=System(id="system", name=artifact_name, version="unspecified"),
        components=components,
        interfaces=interfaces,
        data_stores=data_stores,
        evidence=evidence_items,
    )


def _evidence(catalog: list[Evidence], kind: str, entity_id: str, artifact_name: str) -> str:
    evidence_id = f"cfg_{kind}_{entity_id}"
    catalog.append(
        Evidence(
            id=evidence_id,
            source_type=SourceType.configuration,
            artifact=artifact_name,
            excerpt=None,
            extraction_method=ExtractionMethod.parser,
            confidence=0.8,
        )
    )
    return evidence_id


def _component_ref(interface_id: str) -> str:
    if interface_id.endswith(_INTERFACE_SUFFIX) and len(interface_id) > len(_INTERFACE_SUFFIX):
        return interface_id[: -len(_INTERFACE_SUFFIX)]
    return interface_id
