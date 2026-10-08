# IdentityBinding provenance (Task 1.96)

schema=identity_binding_provenance_v1 repeatable=True

## Binding-driven findings

- A: complete=True binding=cfg_bind_TLS__interface_src_tls_interface impl=src_tls
- D: complete=True binding=cfg_bind_API__interface_src_api_interface impl=src_api

## Non-binding L1/L2 findings

- L2_protocol: binding_id=None impl=src_http

## Completeness

binding-driven=2
complete=2
gaps=0

## Frontend

Drift findings list shows Architecture Evidence, Implementation Evidence, and Configuration Binding Evidence when identity_binding_id is present.

gateway_freeze=(6, 4, 8, 15, 58, 58, 117, 117) passed=True

- Detection conditions are unchanged. Provenance is attached after compare_drift.
- Non-binding findings keep identity_binding_id null.
