# Live LLM pilot summary

This is a controlled observation of live Gemini proposals through the existing validator and reviewed ground-truth slice.
It is not accuracy, not a winner, and not proof that TROPIC improves threat detection.
Provider availability is reported separately from AI output validity and from ground-truth evaluation.

schema=live_llm_pilot_v1 status=completed provider=gemini model=gemini-3.5-flash
interval_s=10.0 winner=False
gateway_counts_ok=True gateway_context_ok=True fido_dma_excluded=True invariants_ok=True

## Scenarios
### connected_sensor_gateway
TROPIC context: candidates=12 applicable=7 direct=4 conditional=3 not_relevant=5 unresolved=0 leakage=0
- control: status=evaluated skipped=False requests=3 accepted_threats=4 rejected=1 duration_ms=103299 invariant=True TP/FP/NE=0/0/4 P/R/F1=None/0.0/None
- tropic: status=evaluated skipped=False requests=3 accepted_threats=3 rejected=1 duration_ms=83410 invariant=True TP/FP/NE=0/0/3 P/R/F1=None/0.0/None
comparison: quality_comparable=True availability_difference=False common=0 control_only=4 tropic_only=3

### firmware_update
TROPIC context: candidates=9 applicable=4 direct=3 conditional=1 not_relevant=5 unresolved=0 leakage=0
- control: status=evaluated skipped=False requests=3 accepted_threats=3 rejected=1 duration_ms=110011 invariant=True TP/FP/NE=0/0/3 P/R/F1=None/0.0/None
- tropic: status=evaluated skipped=False requests=3 accepted_threats=0 rejected=2 duration_ms=114703 invariant=True TP/FP/NE=0/0/0 P/R/F1=None/0.0/None
comparison: quality_comparable=True availability_difference=False common=0 control_only=3 tropic_only=0

### debug_interfaces
TROPIC context: candidates=8 applicable=4 direct=1 conditional=3 not_relevant=4 unresolved=0 leakage=0
- control: status=evaluated skipped=False requests=3 accepted_threats=2 rejected=0 duration_ms=68593 invariant=True TP/FP/NE=0/0/2 P/R/F1=None/0.0/None
- tropic: status=evaluated skipped=False requests=3 accepted_threats=2 rejected=0 duration_ms=82913 invariant=True TP/FP/NE=0/0/2 P/R/F1=None/0.0/None
comparison: quality_comparable=True availability_difference=False common=0 control_only=2 tropic_only=2

## Notes

- Live pilot observations only. Provider availability is not AI quality.
- Ground-truth matches are candidate concepts, not confirmed vulnerabilities.
- TROPIC context is not architecture evidence. This report does not rank models.
- Generated tests were not executed against hardware, networks, or devices.
