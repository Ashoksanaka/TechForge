"""Build an observed CanonicalModel from Mermaid using the existing parser pipeline.

Evidence is restamped as implementation provenance (configuration or source_code).
This does not parse config/C artifacts and does not change intended-model construction.
"""

from __future__ import annotations

from app.extraction.mermaid import parse_mermaid
from app.extraction.semantic import build_canonical_model
from app.model.canonical import CanonicalModel
from app.model.enums import SourceType

_IMPL_TYPES = {SourceType.configuration, SourceType.source_code}


def build_observed_model(
    text: str,
    artifact_name: str = "observed.mmd",
    source_type: SourceType = SourceType.configuration,
) -> CanonicalModel:
    if source_type not in _IMPL_TYPES:
        raise ValueError(
            "Observed models require SourceType.configuration or SourceType.source_code; "
            f"got {source_type.value}."
        )
    model = build_canonical_model(parse_mermaid(text), artifact_name)
    evidence = [
        item.model_copy(update={"source_type": source_type, "artifact": artifact_name})
        for item in model.evidence
    ]
    return model.model_copy(update={"evidence": evidence})
