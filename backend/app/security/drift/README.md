# Architecture ↔ implementation drift

Drift findings are evidence-backed mismatches between **known** intended facts and **known** observed facts. They describe a factual disagreement. They do not establish exploitability.

## Why semantic alignment is required

Architecture (Mermaid) and C/C++ source extraction produce different entity IDs (`MQTT__interface` vs `src_iface_proto_mqtt`). Comparing raw IDs would treat every source-derived entity as unmatched and would never see a real protocol contradiction. Alignment maps explicit semantic facts (protocol+type, storage type, unambiguous normalized names, or exact IDs) before `compare_drift` runs.

A difference in representation is not implementation drift. A drift finding requires an aligned entity, an explicitly established expected property, an explicitly established observed property, and evidence for both sides.

## Comparator

`compare_drift(intended, observed)` still matches **exact entity IDs** only. That path is unchanged for architecture-vs-configuration overlays.

`align_canonical_models` / `compare_aligned_drift` is the source-code alignment layer. It remaps matched implementation IDs onto architecture IDs, then reuses `compare_drift`.

Supported alignment methods: `exact_id`, `protocol_type`, `storage_semantics`, `normalized_name`, `explicit_binding`, `unmatched`. No embeddings, no LLM, no fuzzy similarity. Ambiguous keys stay unmatched.

`identity_binding_alignment.py` converts optional `ConfigurationArtifact.identity_bindings` into candidates **below** L1/L2. Empty bindings leave existing matches unchanged. 1:n/n:1 stay ambiguous. Unknown IDs stay unresolved. A binding that disagrees with L1/L2 is `CONFLICTING_BINDING` and does not replace the match. IdentityBinding is not a DriftFinding and does not set security properties.

Detect Drift may post an optional ConfigurationArtifact JSON (including identity_bindings). Explicit-binding diagnostics live on `AlignmentResult.binding_diagnostics`.

Deterministic alignment is intentionally conservative. Unmatched entities and UNKNOWN properties reduce drift observability, but they are not themselves evidence of insecurity.

Task 1.83 (`source_alignment_gap_v1`) measures that boundary without changing matching. Gateway vs `embedded_probe` currently binds MQTT/JTAG/UART/Flash. SPI/I2C remain unmatched because architecture carries them on a data flow. JTAG/UART/MQTT components are unmatched because source exposes interfaces only. HTTP/HTTPS/DMA/GPIO/MMIO are unmatched because they are absent from the architecture artifact. Flows are unsupported. Matched protocol/type pairs can be comparable; authentication, encryption, and exposure are typically UNKNOWN on both sides, so they are not `no_drift`.

Task 1.85 implements only two bounded Level-3 contextual rules (`contextual_alignment.py`): SPI/I2C architecture-flow ↔ source-interface when a Level-1/2 component alignment already binds a flow endpoint, and hierarchy-aware interface pairing when parent components are already aligned. It does not constitute general semantic alignment.

Task 1.86 evaluates whether those bounded rules increased real cross-artifact coverage. On connected-sensor-gateway vs `embedded_probe` they accepted 0 new pairs. Controlled synthetic successes are not treated as production coverage. Expansion of Level-3 is not justified until richer component/endpoint evidence exists.

Task 1.87 adds function ownership and operation-context facts to SourceCodeIR only. Alignment files are unchanged.

Task 1.95 validates that an accepted IdentityBinding can unlock existing compare_drift for known-vs-known mismatches. UNKNOWN, unresolved, ambiguous, and conflicting bindings produce no findings.

Task 1.96 attaches optional architecture/implementation/IdentityBinding IDs onto DriftFinding after compare_drift. Detection, confidence, and severity are unchanged.

Task 1.98 wires optional ConfigurationArtifact.identity_bindings into run_drift and analyze_project via align_and_compare. Requests without bindings still use exact-ID compare_drift.

Task 1.99 is an evaluation-only MVP boundary audit of that integrated path. It does not add correspondence mechanisms.

Task 2.0 is a demonstration package around the existing analyze_project workflow. It does not change matching, compare_drift, or gateway counts.

## Compared properties

Matched interfaces: protocol, type, authentication, encryption, exposure.

Matched components: privilege level.

Matched datastores: encryption.

UNKNOWN is not DISABLED. Missing is not contradicted. Unmatched entities are recorded as unmatched alignment, not findings. Generated threat/surface/tree/test counts are never compared.

Source-code mapping often leaves encryption, authentication, and exposure unknown. Architecture `enabled` vs source `unknown` is not drift. Only an explicit observed `disabled` (or a different established protocol/type) can contradict.

Alignment confidence is not threat confidence. Drift confidence still cannot exceed the existing 0.5 ceiling.

Source code is implementation evidence (`source_type=source_code`), not a vulnerability verdict.

## Limitations

Deterministic alignment only binds unambiguous protocol/type/storage/name keys. Distinct artifacts (gateway Mermaid vs `embedded_probe`) legitimately leave many entities unmatched. SPI is not DMA, JTAG/UART are not fault injection, and firmware/flash is not secure boot.
