# End-to-end MVP audit (Task 1.97)

schema=end_to_end_mvp_audit_v1 repeatable=True

## 1. Independently auditable chain?

Yes on the align_and_compare path: architecture evidence, IdentityBinding configuration evidence, implementation evidence, and DriftFinding IDs are independently resolvable.

## 2. Are explicit bindings the only source of new correspondence?

Yes on the alignment overlay: no name/protocol/port/file/LLM inference. New pairs require a 1:1 IdentityBinding.

## 3. UNKNOWN safety

passed=True

## 4. Provenance complete?

positive provenance=True

## 5. Attack-model isolation

gateway_freeze_passed=True

## 6. Current MVP boundary

Architecture-first CanonicalModel, deterministic surfaces/STRIDE/trees/tests, conservative L1/L2 alignment,
optional explicit IdentityBinding overlay, existing compare_drift, provenance on DriftFinding.
Product HTTP APIs still compare exact IDs and do not consume identity_bindings.

## 7. Critical gap

CRITICAL_MVP_GAP_IDENTIFIED
- Binding-driven drift is not reachable from project/drift HTTP APIs.
- evidence: run_drift and analyze_project call compare_drift on exact IDs. ConfigurationArtifact.identity_bindings are ignored. Detect Drift UI posts Mermaid text, not identity_bindings.
- next: Wire optional IdentityBinding overlay into project/drift analysis without changing compare_drift semantics.

gateway_freeze=(6, 4, 8, 15, 58, 58, 117, 117) passed=True

- Task 1.97 does not add alignment, heuristics, or API wiring.
- Explicit bindings remain configuration-declared correspondence, not discovery.
