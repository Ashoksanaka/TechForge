"""Source-code intermediate representation. Observed facts only."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from app.model.evidence import Evidence

InterfaceKind = Literal["network", "uart", "spi", "i2c", "jtag", "gpio", "mmio", "dma"]
ProtocolKind = Literal["mqtt", "http", "https"]
SecurityApiKind = Literal[
    "string_copy",
    "memory_copy",
    "memory_allocation",
    "tls",
    "crypto",
    "authentication",
    "signature_verify",
    "firmware_verify",
    "secure_boot_ref",
    "flash_write",
    "flash_erase",
]
NetworkOpKind = Literal["socket", "bind", "listen", "accept", "connect"]
PeripheralOpKind = Literal["spi", "i2c", "uart", "jtag", "gpio", "dma", "mmio"]
StorageOpKind = Literal["flash_erase", "flash_write", "firmware", "update", "bootloader"]
ConstantKind = Literal["protocol", "port", "address", "device", "name"]
StructuralKind = Literal["translation_unit", "header", "namespace", "class", "struct", "enum"]


class SourceLocation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    file: str
    line_start: int
    line_end: int


class SourceFunction(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    name: str
    file: str
    line_start: int
    line_end: int
    parent_module: str
    parent_component: str
    structural_parent_id: str | None = None
    parameters: list[str] = Field(default_factory=list)
    return_type: str | None = None
    contained_interface_ids: list[str] = Field(default_factory=list)
    contained_call_ids: list[str] = Field(default_factory=list)
    contained_operation_ids: list[str] = Field(default_factory=list)
    contained_constant_ids: list[str] = Field(default_factory=list)
    evidence: list[str] = Field(default_factory=list)


class SourceVariable(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    name: str
    type: str
    scope: Literal["file", "function"]
    file: str
    line_start: int
    line_end: int
    function_id: str | None = None
    function_name: str | None = None
    evidence: list[str] = Field(default_factory=list)


class SourceCall(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    caller: str
    callee: str
    caller_function_id: str | None = None
    file: str
    line_start: int
    line_end: int
    evidence: list[str] = Field(default_factory=list)


class SourceInclude(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    header: str
    file: str
    line_start: int
    line_end: int
    resolved_file: str | None = None
    evidence: list[str] = Field(default_factory=list)


class InterfaceIndicator(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    kind: InterfaceKind
    token: str
    file: str
    line_start: int
    line_end: int
    function_id: str | None = None
    function_name: str | None = None
    evidence: list[str] = Field(default_factory=list)


class ProtocolIndicator(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    kind: ProtocolKind
    token: str
    file: str
    line_start: int
    line_end: int
    function_id: str | None = None
    function_name: str | None = None
    evidence: list[str] = Field(default_factory=list)


class SecurityApiIndicator(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    kind: SecurityApiKind
    token: str
    file: str
    line_start: int
    line_end: int
    function_id: str | None = None
    function_name: str | None = None
    evidence: list[str] = Field(default_factory=list)


class NetworkEndpointFact(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    operation_kind: NetworkOpKind
    token: str
    function_id: str | None = None
    function_name: str | None = None
    protocol_token: str | None = None
    local_endpoint: str | None = None
    remote_endpoint: str | None = None
    port: str | None = None
    address: str | None = None
    file: str
    line_start: int
    line_end: int
    evidence: list[str] = Field(default_factory=list)


class PeripheralOwnershipFact(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    operation_kind: PeripheralOpKind
    token: str
    function_id: str | None = None
    function_name: str | None = None
    device_identifier: str | None = None
    surrounding_identifier: str | None = None
    file: str
    line_start: int
    line_end: int
    evidence: list[str] = Field(default_factory=list)


class StorageOperationFact(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    operation_kind: StorageOpKind
    token: str
    function_id: str | None = None
    function_name: str | None = None
    target_identifier: str | None = None
    firmware_token: str | None = None
    file: str
    line_start: int
    line_end: int
    evidence: list[str] = Field(default_factory=list)


class ProtocolConstantFact(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    constant_kind: ConstantKind
    token: str
    macro_name: str | None = None
    associated_operation: str
    associated_operation_id: str | None = None
    function_id: str | None = None
    function_name: str | None = None
    file: str
    line_start: int
    line_end: int
    evidence: list[str] = Field(default_factory=list)


class SourceStructuralUnit(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    kind: StructuralKind
    name: str
    file: str
    line_start: int
    line_end: int
    parent_id: str | None = None
    member_ids: list[str] = Field(default_factory=list)
    evidence: list[str] = Field(default_factory=list)


class SourceDeclaration(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    name: str
    file: str
    line_start: int
    line_end: int
    structural_parent_id: str | None = None
    evidence: list[str] = Field(default_factory=list)


class DeclarationDefinition(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    name: str
    declaration_id: str
    definition_id: str
    declaration_file: str
    definition_file: str
    evidence: list[str] = Field(default_factory=list)


class SourceCodeIR(BaseModel):
    model_config = ConfigDict(extra="forbid")

    artifact_root: str
    files_analyzed: list[str] = Field(default_factory=list)
    functions: list[SourceFunction] = Field(default_factory=list)
    variables: list[SourceVariable] = Field(default_factory=list)
    calls: list[SourceCall] = Field(default_factory=list)
    includes: list[SourceInclude] = Field(default_factory=list)
    interface_indicators: list[InterfaceIndicator] = Field(default_factory=list)
    protocol_indicators: list[ProtocolIndicator] = Field(default_factory=list)
    security_api_indicators: list[SecurityApiIndicator] = Field(default_factory=list)
    network_operations: list[NetworkEndpointFact] = Field(default_factory=list)
    peripheral_operations: list[PeripheralOwnershipFact] = Field(default_factory=list)
    storage_operations: list[StorageOperationFact] = Field(default_factory=list)
    protocol_constants: list[ProtocolConstantFact] = Field(default_factory=list)
    structural_units: list[SourceStructuralUnit] = Field(default_factory=list)
    declarations: list[SourceDeclaration] = Field(default_factory=list)
    declaration_definitions: list[DeclarationDefinition] = Field(default_factory=list)
    unresolved: list[str] = Field(default_factory=list)
    evidence: list[Evidence] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
