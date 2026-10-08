# Research evidence synthesis

Consolidation of Tasks 1.55–1.75. Not a winner and not a security-posture claim.

schema=research_evidence_synthesis_v1 generated_at=2026-09-19T01:08:41.140513+00:00 winner=False repeatable=True claims=9

## 1. Executive findings

- Deterministic gateway analysis remains 6/4/8/15/58/58/117/117 candidate artifacts, not vulnerabilities.
- TROPIC can be retrieved and filtered (12→7 gateway context IDs) without mutating CanonicalModel.
- MockLLM A/B deltas exist and must stay labeled as controlled fixtures.
- Frozen GT could not evaluate Task 1.70's 14 live threats; expansion changed representativeness, not model quality.
- Task 1.75 live comparison is invalid because of HTTP 429 on 15/18 requests.

## 2. System architecture evidence

Eight dataset scenarios. Gateway TROPIC AI-context IDs:
physical:fi_dbg, physical:attack_15, physical:bus_tampering, physical:jtag_reactivation, software:boot_cf_sca, software:buff_overflow_fi, software:code_exe

## 3. Deterministic pipeline evidence (RQ1)

Repeatable=True invariants=True baseline_match=True
6 components / 4 interfaces / 8 flows / 15 surfaces / 58 threats / 58 trees / 117 tests / 117 validation results

## 4. Drift detection evidence (RQ2)

UNKNOWN != disabled. missing evidence -> no drift finding. Dual architecture+implementation evidence is required.
- firmware_update_protection: expected=2 actual=2 passed=True unsupported=False
- debug_interface_exposure: expected=1 actual=1 passed=True unsupported=False
- privileged_component: expected=1 actual=1 passed=True unsupported=False
- firmware_authentication: expected=1 actual=1 passed=True unsupported=False
- sensitive_storage_encryption: expected=1 actual=1 passed=True unsupported=False
- matching_known_properties: expected=0 actual=0 passed=True unsupported=False
- intended_unknown_encryption: expected=0 actual=0 passed=True unsupported=False
- observed_unknown_encryption: expected=0 actual=0 passed=True unsupported=False
- missing_observed_encryption: expected=0 actual=0 passed=True unsupported=False
- unmatched_entity_ids: expected=0 actual=0 passed=True unsupported=False

## 5. TROPIC retrieval evidence (RQ3)

12 retrieved candidates -> 7 AI-context records with 4 direct + 3 conditional and 5 not_relevant. leakage=0.
TROPIC IDs are knowledge_refs only, never architecture evidence.

## 6. TROPIC applicability evidence (RQ4)

Development-set direct P/R=0.28125/1.0 (not a generalization claim).
Holdout 5/6. Matrix 28 matrix cases / 25 evaluated / 25 passed.
Remaining holdout mismatch is the voltage-glitch/FI boundary on debug-only architecture.

## 7. AI-context boundary evidence

Gateway context IDs match Task 1.64 exactly. FIDO/DMA excluded=True. Project integration passed=True.

## 8. Mock A/B evidence (RQ5)

**Controlled MockLLM observations, not real-world security quality.**
Task 1.69 CONTROL accepted threats=21 TROPIC=25.
Micro GT CONTROL P/R/F1=0.8333333333333334/0.5217391304347826/0.6417112299465241.
TROPIC P/R/F1=0.875/0.6956521739130435/0.7750865051903115.
Context leakage=0. invariants_ok=True.

## 9. Ground-truth coverage evidence (RQ6)

Frozen 32: concept=0.7692307692307693 instance=0.8333333333333334 scenario=0.875 embedded=0.375.
Expanded 52: concept=0.9230769230769231 instance=0.9444444444444444 scenario=0.875 embedded=0.4117647058823529.
Covered: elevation_of_privilege, firmware_authenticity, firmware_integrity, firmware_update, http_exposure, https_exposure, jtag_debug, mqtt_exposure, mqtt_spoofing, spi_i2c_peripheral, uart_console.
Partial: fault_injection, firmware_verification, unknown_security_inference.
Uncovered: bus_tampering, cache, cryptographic_weakness, denial_of_service, dma, information_disclosure, memory_corruption, physical_tampering, root_of_trust, side_channel.
This is benchmark representativeness, not a quality or superiority claim.

## 10. Live LLM evidence (RQ7)

### Task 1.70

status=completed 6 arms, requests=18 http={'200': 17, '503': 1}.
14 accepted threats. Strict matcher 0 TP / 0 FP / 14 NE.
Alias newly_resolved=1 still_uncovered=12 framework_mismatch=1.

### Task 1.75

status=partially_completed 6 arms attempted, 1 successful, 5 provider-failed, no retries.
requests=18 http={'200': 3, '429': 15}. CONTROL/TROPIC comparison not valid.
Successful arm frozen 0 TP / 0 FP / 4 NE; expanded 0 TP / 1 FP / 3 NE.
Newly evaluable: ['Side-Channel Analysis on Gateway MCU'].
Still not_evaluable: ['Denial of Service on Firmware Update Manager', 'Tampering of Sensor Handler via Malicious MQTT Messages', 'Flash Memory Wear-Out leading to permanent Denial of Service'].

## 11. Provider limitations

## Live Evaluation Limitations

### Provider availability
15/18 = 83.3% HTTP 429 on Task 1.75. Availability is not AI quality.

### Benchmark coverage
Expanded GT still has no architecture-supported positives for FI, SCA, DMA, cache, secure boot, or root of trust.

### Semantic matching
Live titles often miss reviewed concept tokens even when target/surface align. Not collapsed into a single AI problem.
These three limitations are independent; they are not one AI problem.

## 12. Remaining evaluation gaps

Expanded GT still has no architecture-supported positives for FI, SCA, DMA, cache, secure boot, or root of trust.
Live titles often miss reviewed concept tokens even when target/surface align. Not collapsed into a single AI problem.

## 13. Research claims supported

- Deterministic pipeline is repeatable on the gateway baseline.
- Drift comparator handles supported property mismatches; UNKNOWN is not disabled.
- TROPIC context can be filtered before AI use.
- TROPIC context does not mutate CanonicalModel.
- Frozen GT coverage was insufficient for live embedded proposals.
- Task 1.74 expanded offline evaluability of stored 1.70 titles.
- Live Gemini availability was unstable under Task 1.75 conditions.

## 14. Research claims not supported

- Improved real-world vulnerability detection.
- Superior model quality of Gemini or TROPIC.
- Superiority of TROPIC over CONTROL.
- Generalization to unseen embedded architectures.
- Real hardware validation efficacy.
- Improved security posture.

## 15. Recommended next experimental step

Another live run is not recommended until provider availability is independently characterized (quota/backoff under the existing pacer, without silent retries) and until remaining unevaluable families have either architecture-supported labels or an explicit not_evaluated decision. Do not run live merely to fill 429 gaps.

## Evidence matrix

- c_rq1_stable_pipeline [RQ1/supported/deterministic] The deterministic pipeline produces a repeatable connected-sensor-gateway model with the frozen count baseline. metric=6 components / 4 interfaces / 8 flows / 15 surfaces / 58 threats / 58 trees / 117 tests / 117 validation results
- c_rq2_drift [RQ2/supported/deterministic] Mapped drift scenarios detect supported property mismatches; UNKNOWN is not treated as disabled; missing evidence yields no finding. metric=all_passed=True
- c_rq3_retrieval_boundary [RQ3/supported/retrieval_evaluation] TROPIC retrieval plus applicability yields 12 candidates then 7 AI-context records on the gateway without mutating CanonicalModel. metric=12 -> 7 (4 direct + 3 conditional); 5 not_relevant
- c_rq4_holdout [RQ4/limited/retrieval_evaluation] Applicability filtering is semantically reviewed on a frozen holdout; development-set precision/recall is not a generalization claim. metric=holdout 5/6; matrix 28 matrix cases / 25 evaluated / 25 passed
- c_rq5_mock [RQ5/observed/offline_mock] Filtered TROPIC context changes MockLLM accepted-threat counts and micro-GT scores on the controlled fixture. metric=CONTROL 21 vs TROPIC 25 accepted threats
- c_rq6_coverage [RQ6/measured/reviewed_ground_truth] The frozen 32-item GT was not representative of the embedded threat space; Task 1.74 expanded representativeness without claiming model quality. metric=concept-family 0.769 -> 0.923; threat-instance 0.833 -> 0.944
- c_rq7_live70 [RQ7/observed/live_llm] Task 1.70 completed six live arms; all 14 accepted threats were not_evaluable on the frozen matcher. metric=18 requests; 14 accepted; TP=0 FP=0 NE=14; alias newly_resolved=1
- c_rq7_live75 [RQ7/limited/provider_telemetry] Task 1.75 could not compare CONTROL vs TROPIC because five of six arms failed with HTTP 429. metric=18 requests; 3x200; 15x429; 1 successful arm; expanded 0/1/3 on 4 threats
- c_no_tropic_winner [RQ5/supported/offline_mock] No experiment in this series demonstrates TROPIC superiority over CONTROL for real-world security. metric=declared_winner=false on live and unified benchmarks

## Notes

- Historical live numbers are read from stored artifacts when present.
- Deterministic/TROPIC/MockLLM figures come from frozen evaluation modules, not new live calls.
- This report does not rank models or recommend TROPIC adoption.
