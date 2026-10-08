# IdentityBinding project integration (Task 1.98)

schema=identity_binding_project_integration_v1 repeatable=True

## 1. Previously validated internally

align_and_compare already accepted 1:1 IdentityBindings and compare_drift already scored known mismatches.

## 2. Now reachable through the real project workflow

POST /api/drift and POST /api/project/analyze consume ConfigurationArtifact.identity_bindings.
Detect Drift optional configuration JSON posts the same artifact. Analyze Project already had a configuration editor.

## 3. Explicit versus inferred correspondence

Bindings remain explicit configuration mappings. No-binding Handler/handle_request stays unmatched.

## 4. Drift enabled by the binding

Handler__interface ↔ handle_request__interface encryption enabled vs disabled findings=1

## 5. No binding supplied

Handler unmatched without binding findings=0

gateway_freeze=(6, 4, 8, 15, 58, 58, 117, 117) passed=True

- Capability is configuration-declared correspondence, not inference.
- compare_drift semantics are unchanged.
