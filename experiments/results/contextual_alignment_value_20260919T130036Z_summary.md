# Contextual alignment value (Task 1.86)

schema=contextual_alignment_value_v1 repeatable=True

## 1. What changed from Task 1.84 to 1.85

Task 1.85 added two bounded Level-3 rules beside unchanged Level-1/2 matching: SPI/I2C flow↔interface with an existing endpoint component alignment, and hierarchy-aware interface pairing. It did not implement general semantic alignment.

## 2. Did real gateway alignment improve?

No. Gateway vs embedded_probe accepted 0 new Level-3 pairs.
L1/L2 matches remained 4 (MQTT, JTAG, UART, Flash). Final matches=4 (delta=0).
Controlled-case success is not treated as real cross-artifact coverage.

## 3. Was safety preserved?

safety_violations=0 negative_controls_passed=True new_drift_findings=0.

## 4. What gaps remain

- Handler / source software component: granularity_or_representation_mismatch [inferred_from_artifact_structure]
- Update / firmware-related source evidence: granularity_or_representation_mismatch [inferred_from_artifact_structure]
- MCU: unsafe_to_infer_automatically [inferred_from_artifact_structure]
- DMA: unsafe_to_infer_automatically [measured]
- GPIO: requires_richer_source_evidence [measured]
- MMIO: requires_richer_source_evidence [measured]
- HTTP / HTTPS: unsafe_to_infer_automatically [measured]
- SPI / I2C: requires_richer_source_evidence [measured]
- NETWORK: insufficient_explicit_semantics [measured]
- flows: granularity_or_representation_mismatch [measured]

## 5. Is another contextual-alignment implementation task justified?

expansion_justified=False
Real gateway vs embedded_probe accepted 0 Level-3 pairs. SPI/I2C flow alignment did not fire because no Level-1/2 component alignment binds a flow endpoint. Controlled synthetic successes do not increase cross-artifact coverage and do not justify adding more Level-3 rules. Names alone are not sufficient to invent Handler↔embedded_probe correspondence.
recommended_next_direction=collect_richer_source_evidence_first

## Notes

- This evaluation does not invent benefits for Level-3 from synthetic tests alone.
- No winner and no quality score.
- AI candidate generation is not recommended as an implemented next step; evidence gates would still apply.
