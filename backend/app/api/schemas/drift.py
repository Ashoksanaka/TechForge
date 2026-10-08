from typing import Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.extraction.configuration import ConfigurationArtifact
from app.model.drift import DriftFinding
from app.model.enums import ExtractionMethod, SourceType
from app.model.evidence import EvidenceLocation

_MAX_ARCHITECTURE = 200_000

ObservedSourceType = Literal["configuration", "source_code"]
ObservedArtifactType = Literal["mermaid", "configuration"]


class DriftAnalyzeRequest(BaseModel):
    """Observed artifacts may be Mermaid or the explicit configuration schema.

    Configuration is schema-constrained; arbitrary JSON is not interpreted.
    Missing or unknown configuration properties are not treated as insecure.
    """

    model_config = ConfigDict(extra="forbid")

    intended_text: str = Field(min_length=1, max_length=_MAX_ARCHITECTURE)
    observed_text: str | None = Field(default=None, max_length=_MAX_ARCHITECTURE)
    observed_configuration: ConfigurationArtifact | None = None
    observed_artifact_type: ObservedArtifactType = "mermaid"
    intended_artifact_name: str = "architecture.mmd"
    observed_artifact_name: str = "observed.mmd"
    observed_source_type: ObservedSourceType = "configuration"

    @model_validator(mode="after")
    def validate_observed_artifact(self) -> Self:
        if self.observed_artifact_type == "mermaid":
            if self.observed_text is None:
                raise ValueError("observed_text is required when observed_artifact_type is mermaid")
            return self
        if self.observed_configuration is None:
            raise ValueError(
                "observed_configuration is required when observed_artifact_type is configuration"
            )
        if self.observed_source_type != "configuration":
            raise ValueError(
                "observed_source_type must be configuration when observed_artifact_type is configuration"
            )
        return self


class DriftEvidence(BaseModel):
    model_config = ConfigDict(extra="forbid")

    evidence_id: str
    source_type: SourceType
    artifact: str
    location: EvidenceLocation | None = None
    excerpt: str | None = None
    extraction_method: ExtractionMethod
    confidence: float


class DriftFindingView(DriftFinding):
    architecture_evidence: DriftEvidence
    implementation_evidence: DriftEvidence


class DriftAnalyzeResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    findings: list[DriftFindingView]
    finding_count: int
    intended_component_count: int
    observed_component_count: int
    intended_interface_count: int
    observed_interface_count: int
    intended_datastore_count: int
    observed_datastore_count: int
