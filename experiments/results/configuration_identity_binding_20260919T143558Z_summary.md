# Configuration identity binding (Task 1.92)

schema=configuration_identity_binding_v1 repeatable=True

## 1. What IdentityBinding represents

A declarative configuration record that states architecture_entity_id ↔ implementation_entity_id.
It is evidence, not an alignment result and not a CanonicalModel entity.

## 2. What evidence is mandatory

Non-empty architecture_entity_id, implementation_entity_id, deterministic binding id,
and configuration provenance (source_type=configuration, extraction_method=parser, artifact, excerpt JSON path).

## 3. What remains optional

implementation_kind, endpoint, protocol, port, bus. identity_bindings itself defaults to empty.

## 4. What is intentionally NOT inferred

Names, file names, function names, namespaces, protocol words, ports, or buses do not create bindings.
Protocol/bus values are not security properties. Bindings are not fed into alignment.

## 5. Alignment logic

alignment_unchanged=True

## 6. Backward compatibility

backward_compatibility=True determinism=True
gateway_freeze=(6, 4, 8, 15, 58, 58, 117, 117) passed=True

- Task 1.92 does not consume identity bindings in alignment or project analysis.
- JSON path excerpts are used; line numbers are not fabricated.
