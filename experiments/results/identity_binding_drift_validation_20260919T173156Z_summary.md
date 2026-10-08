# IdentityBinding drift validation (Task 1.95)

schema=identity_binding_drift_validation_v1 repeatable=True

## 1. Can explicit bindings safely unlock drift comparison?

Yes. A 1:1 accepted IdentityBinding remaps implementation IDs onto architecture IDs,
then the existing compare_drift engine compares known properties. Bindings do not
invent properties or findings.

## 2. Controlled mismatches detected

- A
- D

## 3. UNKNOWN / unresolved / ambiguous / conflict suppression

- B: findings=0 passed=True
- C: findings=0 passed=True
- E: findings=0 passed=True
- F: findings=0 passed=True
- G: findings=0 passed=True
- U1: findings=0 passed=True
- U2: findings=0 passed=True

## 4. Did a binding itself create a drift finding?

No. IdentityBinding is correspondence evidence only. Findings come from compare_drift after alignment.

## 5. Provenance

provenance-complete findings=2
DriftFinding stores remapped entity_id (architecture ID) plus architecture/implementation evidence IDs.
The original implementation entity ID and binding ID are recovered from AlignmentResult, not stored on DriftFinding.

## 6. Production semantics

No matching-heuristic, contextual-rule, or compare_drift changes. Evaluation-only orchestration.
gateway_freeze=(6, 4, 8, 15, 58, 58, 117, 117) passed=True

- Positive cases A and D disappear when the IdentityBinding is removed.
- UNKNOWN remains UNKNOWN. Ambiguous and unresolved bindings produce no drift.
