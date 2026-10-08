# IdentityBinding MVP boundary audit (Task 1.99)

schema=identity_binding_mvp_boundary_audit_v1 repeatable=True

- end_to_end_provenance: PASS
- api_contract: PASS
- binding_isolation: PASS
- alignment_precedence: PASS
- unknown_safety: PASS
- attack_model_isolation: PASS
- repeatability: PASS

## Supported correspondence

- L1 exact entity ID
- L2 deterministic semantic identity (protocol+type, storage, unambiguous name)
- explicit 1:1 ConfigurationArtifact.identity_bindings below L1/L2
- bounded L3 contextual rules that cannot override stronger matches

## Deliberately not supported

- fuzzy matching
- embeddings
- LLM correspondence
- automatic name/file/namespace/port/protocol binding
- 1:n or n:1 auto-resolution
- IdentityBinding as a security-property source

## Known limitations

- Unmatched IDs and UNKNOWN properties produce no drift; that is reduced observability, not insecurity.
- DriftFindingView exposes binding provenance as IDs, not a nested Configuration Binding Evidence object.
- Gateway vs embedded_probe still has L3=0; SPI/I2C remain unmatched without richer endpoint evidence.
- This audit is not a vulnerability-detection accuracy score.

implementation_decision=NO_NEW_IMPLEMENTATION_REQUIRED
another_implementation_task_justified=False
gateway_freeze=(6, 4, 8, 15, 58, 58, 117, 117) passed=True

- Task 1.99 is evaluation-only unless a correctness defect is found.
- Explicit IdentityBinding remains the only new correspondence mechanism at the project/API boundary.
