# Security test-case generation

Produces **test specifications**, not live execution. Generated cases never send packets, flash firmware, or touch JTAG/UART hardware.

## Safety

Prefer configuration inspection, property checks, bounded malformed-input rejection, and authorization checks. `safety.py` rejects destructive wording (uncontrolled flood, brick/destroy, disable controls, capture unencrypted secrets).

## Patterns

STRIDE: identity rejection, integrity rejection, unauthorized-read rejection, resource-limit **configuration** and bounded malformed input, audit records, and (only when the threat exists) privilege-boundary denial.

Embedded: JTAG debug-lock configuration, UART authorization/output, peripheral malformed-command rejection, firmware-update authenticity rejection, storage protection.

## UNKNOWN

Unknown authentication → verify **whether** authentication is required, not that it is bypassable. Unknown encryption → verify **whether** confidentiality is applied, not “capture unencrypted…”. Unknown privilege → no elevation test. Unknown exposure → do not assume remote/internet reachability.

## Status and evidence

All tests start as `not_run`. Evidence IDs are reused from the linked threat (Architecture → surface → threat → tree node via `attack_path` → test).

## Limitations

Generated cases are plans only: they do not prove a vulnerability, do not execute, and do not estimate feasibility. Coverage follows threat candidates; missing surfaces or threats produce missing tests. Dynamic or live-device validation belongs to a later execution layer.
