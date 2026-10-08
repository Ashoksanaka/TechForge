"""Deterministic Architecture IR to Canonical Model classification.

Closed Mermaid class vocabulary interpreted by the builder:
auth_required (Interface.authenticated) and encryption_required
(DataStore.encrypted). Other labels are not security inference.
"""

from app.extraction.semantic.builder import build_canonical_model
from app.extraction.semantic.classifier import load_protocol_registry, match_protocols

__all__ = [
    "build_canonical_model",
    "load_protocol_registry",
    "match_protocols",
]
