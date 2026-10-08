# Semantic alignment contract

schema=semantic_alignment_contract_v1
repeatable=True

## Frozen Task 1.82 baseline

Architecture 4/11 = 0.364; source 4/13 = 0.308.
Matched=['MQTT', 'JTAG', 'UART', 'Flash']; comparable=6; unknown=10; drift=0.
These are baseline measurements, not quality scores.

## Alignment levels

- level_0_no_alignment: No defensible correspondence.
- level_1_exact_identity: Same stable semantic or entity identifier.
- level_2_deterministic_semantic_identity: Task 1.82 mechanisms only: exact_id, normalized_name, protocol_type, storage_semantics.
- level_3_contextual_semantic_alignment: A future aligner may combine protocol, interface type, component association, surrounding flow, source-code API, and architecture labels only when the combination is unambiguous.
- level_4_ambiguous_candidate: Multiple plausible entities exist. Must not become an automatic match. No tie-breaking.
- level_5_unmatched: Insufficient evidence. Distinct from Level 4.

## Evidence rule

- required: architecture entity ID
- required: source entity ID
- required: alignment level
- required: alignment method
- required: supporting architecture evidence IDs
- required: supporting source evidence IDs
- required: rationale
- required: confidence
- required: ambiguity status
- Do not infer a flow solely because both sides contain the same protocol word.

## Prohibited inferences

- P01: SPI → DMA
- P02: I2C → DMA
- P03: JTAG → fault injection
- P04: UART → fault injection
- P05: MCU → root of trust
- P06: firmware → secure boot
- P07: crypto API → side-channel vulnerability
- P08: strcpy → confirmed buffer overflow
- P09: HTTPS → authenticated
- P10: HTTPS → encrypted implementation
- P11: socket → internet exposure
- P12: network API → external exposure
- P13: similar names → same entity when multiple candidates exist

## Gap mapping

- SPI/I2C flow vs interface: representation mismatch → contextual endpoint alignment (solves=not_claimed)
- component/interface duplication: granularity mismatch → hierarchy-aware alignment (solves=not_claimed)
- source DMA: unmatched → explicit architecture/source capability alignment (solves=not_claimed)
- source HTTP/HTTPS: unmatched → contextual interface alignment (solves=not_claimed)
- UNKNOWN properties: unobservable → implementation property extraction (solves=not_claimed)
- flows: unsupported entity comparison → flow-level semantic alignment (solves=not_claimed)

## Future metrics

- alignment_precision: correct alignments / proposed alignments [not_evaluated]
- alignment_recall: correct alignments / reviewed alignable pairs [not_evaluated]
- ambiguity_preservation: correctly unresolved ambiguous cases / reviewed ambiguous cases [not_evaluated]
- unmatched_precision: correctly left-unmatched cases / reviewed unmatched cases [not_evaluated]
- drift_safety: false drift findings on UNKNOWN, unmatched, ambiguous, and prohibited-inference cases (must be 0) [not_evaluated]

## Safety

- It is preferable to leave a genuinely alignable pair unmatched than to create a false correspondence that can produce a false drift finding.
- Alignment recall must not be optimized by weakening evidence requirements.

## Research answers

- RQ1 [inferred_from_artifact_structure] Two entities may be aligned only with architecture and source IDs, an explicit level/method, evidence IDs on both sides, a rationale, separate alignment confidence, and unambiguous status. Level 3 additionally requires an unambiguous combination of allowed contextual facts.
- RQ2 [inferred_from_artifact_structure] SPI/I2C flow-vs-interface, component/interface hierarchy, and some flow correspondences are plausible Level 3 targets if endpoint evidence is unambiguous.
- RQ3 [measured] UNKNOWN authentication/encryption/exposure and HTTPS-named-but-unknown implementation properties require richer source-code semantics, not only a better matcher.
- RQ4 [measured] Source-only DMA/HTTP/HTTPS and architecture-only MCU remain unmatched without additional architecture or implementation evidence. Ambiguous equal candidates remain Level 4.
- RQ5 [inferred_from_artifact_structure] It is preferable to leave a genuinely alignable pair unmatched than to create a false correspondence that can produce a false drift finding. Alignment recall must not be optimized by weakening evidence requirements. Drift requires aligned entities, known≠known properties, and both evidence IDs. UNKNOWN, unmatched, ambiguous, and prohibited inferences must not emit drift. Alignment confidence must not create a finding.

## Notes

- This contract specifies a future aligner. It does not implement one.
- Alignment pairs alone must not create DriftFinding records.
- Levels 4 and 5 must not be collapsed.
- Future metrics are defined and not_evaluated.
- The future approach is not claimed to solve Task 1.83 gaps.
