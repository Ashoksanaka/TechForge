"""Attach alignment correspondence IDs onto DriftFinding records after compare_drift.

Does not change when a finding is produced or how confidence/severity are scored.
"""

from __future__ import annotations

from app.model.drift import DriftFinding
from app.security.drift.source_alignment import AlignmentMethod, AlignmentResult


def attach_alignment_provenance(
    findings: list[DriftFinding],
    alignment: AlignmentResult,
    contextual_accepted: list | None = None,
) -> list[DriftFinding]:
    refs: dict[str, tuple[str | None, str | None, str | None, list[str]]] = {}
    for pair in alignment.matches:
        if not pair.architecture_entity_id:
            continue
        explicit = pair.alignment_method is AlignmentMethod.explicit_binding
        refs[pair.architecture_entity_id] = (
            pair.architecture_entity_id,
            pair.implementation_entity_id,
            pair.binding_id if explicit else None,
            list(pair.binding_evidence) if explicit else [],
        )
    for pair in contextual_accepted or []:
        arch = getattr(pair, "compare_architecture_id", None) or getattr(pair, "architecture_entity_id", None)
        impl = getattr(pair, "source_entity_id", None)
        if arch and arch not in refs:
            refs[arch] = (getattr(pair, "architecture_entity_id", arch), impl, None, [])
    attached: list[DriftFinding] = []
    for finding in findings:
        ref = refs.get(finding.entity_id)
        if ref is None:
            attached.append(finding)
            continue
        architecture_id, implementation_id, binding_id, binding_evidence = ref
        attached.append(
            finding.model_copy(
                update={
                    "architecture_entity_id": architecture_id,
                    "implementation_entity_id": implementation_id,
                    "identity_binding_id": binding_id,
                    "identity_binding_evidence_ids": binding_evidence,
                }
            )
        )
    return attached
