# IdentityBinding alignment readiness (Task 1.93)

schema=identity_binding_alignment_readiness_v1 decision=SAFE_ALIGNMENT_INPUT repeatable=True

## 1. Why explicit bindings differ from heuristic matching

A correspondence exists only when a configuration record names both entity IDs.
Handler and handle_request stay unmatched without that record. The binding is the identity declaration,
not a name, protocol, port, file, function, or namespace similarity score.

## 2. Which binding forms are valid

1:1 bindings whose architecture and implementation IDs exist, with configuration provenance.
Optional endpoint/protocol/port/bus are descriptive metadata, not identity.

## 3. Ambiguity and cardinality

The schema accepts one-to-many and many-to-one records (distinct pairs). For alignment they are
AMBIGUOUS_BINDING / cardinality-sensitive, not automatically confirmed identity.
Duplicate binding IDs are invalid. Unknown entity IDs are unresolved, not invented.

## 4. Why bindings do not establish security properties

IdentityBinding has no encrypted/authenticated/exposure/privilege fields.
HTTPS→endpoint does not set encryption. Identity and security properties stay separate.

## 5. Can they safely become an alignment input?

SAFE_ALIGNMENT_INPUT: A 1:1 IdentityBinding with configuration provenance and resolvable entity IDs is an explicit deterministic correspondence. It is not name similarity. Cardinality collisions stay ambiguous. Unknown IDs stay unresolved. Security properties stay separate. Production alignment is unchanged.

## 6. Next implementation task

Implement IdentityBinding as an explicit alignment input.

gateway_freeze=(6, 4, 8, 15, 58, 58, 117, 117) passed=True

- Task 1.93 does not consume IdentityBinding in production alignment.
- Optional protocol/port/endpoint/bus are descriptive, not identity.
