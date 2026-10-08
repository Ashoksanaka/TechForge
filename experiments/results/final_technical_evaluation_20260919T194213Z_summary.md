# Final technical evaluation (Task 2.1)

Evidence consolidation of Tasks 1.1–2.0. Not a vulnerability-detection accuracy score.
schema=final_technical_evaluation_v1 repeatable=True production_semantics_changed=False

## Inventory

- deterministic_gateway: available experiments/results/final_mvp_demo_20260919T192154Z.json Latest timestamped artifact for this prefix.
- source_structure: available experiments/results/source_structure_20260919T140211Z.json Latest timestamped artifact for this prefix.
- source_evidence: available experiments/results/source_evidence_20260919T133305Z.json Latest timestamped artifact for this prefix.
- source_alignment: available experiments/results/source_alignment_20260919T173158Z.json Latest timestamped artifact for this prefix.
- source_alignment_gap: available experiments/results/source_alignment_gap_20260919T171057Z.json Latest timestamped artifact for this prefix.
- contextual_alignment: available experiments/results/contextual_alignment_value_20260919T171057Z.json Latest timestamped artifact for this prefix.
- identity_binding_drift: available experiments/results/identity_binding_drift_validation_20260919T173156Z.json Latest timestamped artifact for this prefix.
- identity_binding_integration: available experiments/results/identity_binding_project_integration_20260919T183200Z.json Latest timestamped artifact for this prefix.
- identity_binding_boundary: available experiments/results/identity_binding_mvp_boundary_audit_20260919T191227Z.json Latest timestamped artifact for this prefix.
- mvp_demo: available experiments/results/final_mvp_demo_20260919T192154Z.json Latest timestamped artifact for this prefix.
- release_audit: available experiments/results/research_release_audit_20260919T012547Z.json Latest timestamped artifact for this prefix.
- research_synthesis: available experiments/results/research_evidence_synthesis_20260919T010841Z.json Latest timestamped artifact for this prefix.
- live_llm_pilot: available experiments/results/live_llm_pilot_20260918T233032Z.json Latest timestamped artifact for this prefix.
- live_llm_expanded: available experiments/results/live_llm_expanded_gt_pilot_20260919T004416Z.json Latest timestamped artifact for this prefix.
- gemini_availability: available experiments/results/gemini_availability_20260919T011332Z.json Latest timestamped artifact for this prefix.
- identity_binding_provenance: available experiments/results/identity_binding_provenance_20260919T174407Z.json Latest timestamped artifact for this prefix.

## Evaluation dimensions

### A. Architecture understanding

- Evaluated: Mermaid → CanonicalModel entity counts
- Method: evaluate_project_scenario + final_mvp_demo
- Dataset: connected_sensor_gateway
- Observable: 6/4/8 entities
- Result: (6, 4, 8)
- Interpretation: Architecture-first model construction is repeatable on the fixture.
- Limitation: Fixture-scale, not a product inventory.

### B. Attack-surface extraction

- Evaluated: Deterministic surface rules
- Method: project pipeline freeze
- Dataset: connected_sensor_gateway
- Observable: attack_surface_count
- Result: 15
- Interpretation: Surfaces are interaction-point candidates.
- Limitation: Not confirmed exposures.

### C. Threat generation

- Evaluated: STRIDE + selected EMB3D candidate threats
- Method: project pipeline freeze
- Dataset: connected_sensor_gateway
- Observable: threat_count
- Result: 58 candidate threats
- Interpretation: Generation of candidates, not vulnerability confirmation.
- Limitation: Candidates are not confirmed findings.

### D. Attack-tree generation

- Evaluated: Trees from candidate threats
- Method: project pipeline freeze
- Dataset: connected_sensor_gateway
- Observable: attack_tree_count
- Result: 58
- Interpretation: Trees follow candidate threats.
- Limitation: Tree existence does not prove exploitability.

### E. Security-test generation

- Evaluated: Test specifications
- Method: project pipeline freeze
- Dataset: connected_sensor_gateway
- Observable: security_test_count
- Result: 117 specifications
- Interpretation: Specifications with NOT RUN until the validation harness is used.
- Limitation: Not hardware execution.

### F. Safe validation

- Evaluated: Local validation harness outcomes
- Method: project pipeline freeze
- Dataset: connected_sensor_gateway
- Observable: validation_result_count
- Result: 117
- Interpretation: Safe local checks, including INCONCLUSIVE when evidence is insufficient.
- Limitation: Intentionally not operational exploitation.

### G. AI augmentation

- Evaluated: MockLLM regression and stored Gemini runs
- Method: final_mvp_demo MockLLM; stored live_llm_pilot / gemini_availability
- Dataset: gateway + three live scenarios
- Observable: accepted/rejected; provider HTTP status
- Result: MockLLM accepted_threats=1 rejected=5; Gemini availability=stopped_persistent_429
- Interpretation: Offline MockLLM shows validation gates. Live Gemini availability was unstable.
- Limitation: MockLLM is not real-world LLM performance. 429 is availability, not quality.

### H. Embedded-security knowledge augmentation

- Evaluated: TROPIC retrieval and applicability
- Method: stored research_release_audit tropic evidence
- Dataset: connected_sensor_gateway
- Observable: retrieved vs AI-context vs holdout
- Result: 12 retrieved → 7 AI-context; holdout 5/6 in research_release_audit
- Interpretation: Knowledge filtering is separate from threat-generation quality.
- Limitation: Retrieved ≠ applicable. Offline CONTROL vs TROPIC is not production LLM effectiveness.

### I. Architecture/source correspondence

- Evaluated: L1/L2/L3 and IdentityBinding overlay
- Method: source_alignment + contextual_alignment_value + boundary audit
- Dataset: gateway vs embedded_probe
- Observable: matched pairs; L3 accepted
- Result: L1/L2 MQTT/JTAG/UART/Flash; L3 accepted recorded in experiments/results/contextual_alignment_value_20260919T171057Z.json
- Interpretation: Conservative correspondence only.
- Limitation: L3 did not increase real gateway coverage.

### J. Architecture-vs-implementation drift

- Evaluated: compare_drift after alignment/bindings
- Method: final_mvp_demo + identity_binding audits
- Dataset: Handler HTTPS + configuration; gateway source fixture
- Observable: finding counts
- Result: {'source_fixture_findings': 0, 'source_l1_l2': ['Flash', 'JTAG', 'MQTT', 'UART'], 'no_binding_findings': 0, 'valid_binding_findings': 1, 'unresolved_findings': 0, 'unknown_findings': 0, 'presentation': 'drift finding between expected and observed security properties'}
- Interpretation: Drift is a known-vs-known property mismatch, not a vulnerability.
- Limitation: Zero source-fixture drift is not proof of zero defects.

### K. Evidence/provenance

- Evaluated: IDs from architecture through binding to DriftFinding
- Method: identity_binding_mvp_boundary_audit + demo provenance_summary
- Dataset: Handler binding case
- Observable: provenance complete
- Result: True
- Interpretation: Binding-driven drift is independently auditable.
- Limitation: DriftFindingView uses binding IDs rather than a nested configuration-evidence object.

### L. Safety/UNKNOWN handling

- Evaluated: UNKNOWN, unmatched IDs, binding isolation
- Method: boundary audit unknown_safety / binding_isolation
- Dataset: API negatives A–J
- Observable: PASS/FAIL
- Result: unknown_safety=PASS isolation=PASS
- Interpretation: Missing information is not treated as disabled/insecure.
- Limitation: Reduced observability is not a security proof.

### M. Reproducibility

- Evaluated: Repeated serialized evaluation dumps
- Method: demo/boundary repeatable flags + this report
- Dataset: connected_sensor_gateway
- Observable: byte-identical dumps excluding timestamps
- Result: demo_repeatable=True boundary_repeatable=True
- Interpretation: Deterministic offline path is reproducible.
- Limitation: Live Gemini is not part of the reproducible demo.

## Deterministic baseline

{'scenario': 'connected_sensor_gateway', 'components': 6, 'interfaces': 4, 'flows': 8, 'attack_surfaces': 15, 'candidate_threats': 58, 'attack_trees': 58, 'security_tests': 117, 'validation_results': 117, 'current_counts': [6, 4, 8, 15, 58, 58, 117, 117], 'current_match': True, 'detection_vs_generation': 'surfaces=detection candidates; threats=candidate generation; tests=specifications; validation_results=safe local harness outcomes'}

## Claim / evidence matrix

| Claim | Evidence | Status | Qualification |
| --- | --- | --- | --- |
| architecture diagrams can be transformed into a canonical security model | gateway freeze match=True via evaluate_project_scenario and final_mvp_demo | SUPPORTED | Demonstrated on the Connected Sensor Gateway Mermaid fixture. |
| deterministic rules can identify embedded attack surfaces | attack_surface_count=15 on the gateway fixture | SUPPORTED | Surfaces are candidates, not confirmed exposures. |
| STRIDE + selected EMB3D can produce candidate threats | threat_count=58; frameworks STRIDE and EMB3D in final_mvp_demo | SUPPORTED | These are candidate threats, not confirmed vulnerabilities. |
| attack trees can be generated deterministically | attack_tree_count=58 matching candidate threats | SUPPORTED | Trees follow generated candidates. |
| security-test specifications can be generated deterministically | security_test_count=117 specifications | SUPPORTED | Specifications are not executed hardware tests. |
| AI can augment the deterministic baseline | MockLLM demo accepted_threats=1; live Gemini stopped_persistent_429 | PARTIALLY_SUPPORTED | Offline MockLLM augmentation is demonstrated. Live Gemini/NVIDIA was unstable and is not required for the demo. MockLLM is not production LLM performance. |
| AI output can be constrained by evidence/schema/safety validation | final_mvp_demo rejected=5; research_release_audit AI safety boundaries; evaluate_project_ai_mock | SUPPORTED | Validator gates are demonstrated on MockLLM fixtures, not as a quality judge. |
| TROPIC knowledge can provide additional embedded-security context | research_release_audit: 12 candidates → 7 AI-context records; holdout 5/6 | PARTIALLY_SUPPORTED | Retrieval/applicability is supported as knowledge context. It is not architecture evidence and not a live LLM quality result. |
| architecture/source correspondence can be performed conservatively | source_alignment L1/L2 MQTT/JTAG/UART/Flash; L3=0 on real fixture | PARTIALLY_SUPPORTED | Conservative matches exist. Coverage is incomplete; unmatched entities remain. |
| explicit implementation identity bindings can enable auditable drift detection | valid binding → 1 encryption drift finding with complete provenance in final_mvp_demo | SUPPORTED | The finding is a known-vs-known property mismatch, not a vulnerability. |
| UNKNOWN semantics prevent unsupported security conclusions | boundary unknown_safety=PASS; demo unknown findings=0 | SUPPORTED | UNKNOWN/missing is not treated as disabled. |
| the system detects vulnerabilities automatically | No evaluation treats generated threats or drift findings as confirmed vulnerabilities. | NOT_SUPPORTED | Candidate generation and drift comparison are not automatic vulnerability detection. |

## Limitations

- Architecture-first scope: CanonicalModel is driven by the architecture artifact. (project pipeline / release audit)
- C/C++ source support is bounded to the conservative extractor and fixtures. (experiments/results/source_alignment_20260919T173158Z.json)
- No general-purpose code vulnerability analysis is implemented. (source extraction README + NOT_SUPPORTED automatic-vulnerability claim)
- Implementation correspondence is limited; many gateway/source entities remain unmatched. (experiments/results/source_alignment_20260919T173158Z.json)
- Explicit identity binding is required for certain cross-artifact drift cases. (final_mvp_demo no-binding vs valid-binding)
- L3 did not improve real gateway coverage. (experiments/results/contextual_alignment_value_20260919T171057Z.json)
- Source fixture limitations constrain which properties are known and comparable. (experiments/results/source_alignment_20260919T173158Z.json)
- Live provider rate limiting/availability blocked reliable live quality evaluation. (experiments/results/gemini_availability_20260919T011332Z.json)
- MockLLM is not representative of production LLM behavior. (final_mvp_demo ai_mode MockLLMProvider)
- Candidate threats are not confirmed vulnerabilities. (final_mvp_demo threat_summary.label)
- Validation is intentionally safe and limited. (security_test_summary specifications; validation harness)
- No proof that zero detected drift means zero real-world drift. (gateway vs embedded_probe drift_count=0)

## Final research position

### What is demonstrated

The MVP transforms a Connected Sensor Gateway Mermaid architecture into a repeatable CanonicalModel, then generates candidate attack surfaces, STRIDE/EMB3D candidate threats, attack trees, security-test specifications, and safe local validation results at frozen counts 6/4/8/15/58/58/117/117. Optional MockLLM proposals are validated and kept out of CanonicalModel. Conservatively aligned architecture/source pairs (MQTT/JTAG/UART/Flash) do not imply defects. Explicit 1:1 IdentityBindings can unlock compare_drift for known-vs-known properties, with full provenance, without treating UNKNOWN or unmatched IDs as insecure.

### What remains future work

Richer implementation evidence before additional L3 rules; live-provider stability before live quality claims; broader source-language and correspondence coverage; reviewed ground-truth expansion remains a benchmark, not automatic vulnerability confirmation.

