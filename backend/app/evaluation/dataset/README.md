# Evaluation dataset

Small, versioned Mermaid architectures used to compare deterministic analysis with AI proposals.

Expected **concepts** are security concerns that should be considered (MQTT spoofing, JTAG exposure, firmware update integrity). They are **not** confirmed vulnerabilities or ground-truth CVEs.

Expected attack surfaces use normalized labels (mqtt, jtag), not generated IDs. Expected security properties record what the architecture states (HTTPS encryption enabled, or authentication unknown).

## Add a scenario

1. Add `architectures/<id>.mmd` (declare nodes, then edges with node IDs only).
2. Register it in `expected.py` with concepts, surface labels, properties, and notes.
3. Add a mock payload branch in `mocks.py`.
4. Run `list_scenarios()` / `build_baseline(id)` tests.

## Limitations

Eight scenarios cannot represent all embedded systems. Concept coverage is not recall. The dataset lives under `backend/` so Docker tests can load files.
