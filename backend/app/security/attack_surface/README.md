# Attack-surface detection

Detects locations where an attacker may interact with, influence, observe, or reach the system. It does **not** decide that those locations are vulnerable, insecure, unauthenticated, or unencrypted.

## Rules

Deterministic matchers with stable IDs `AS-001` … `AS-020` (network, wireless, protocol, API, untrusted paths, debug/peripheral buses, firmware/storage, and conservative trust/privilege/asset rules). See `rules.py`.

## Topology

Interface `exposure` stays `unknown` unless the CanonicalModel already set it or a DataFlow from an ExternalEntity/untrusted source reaches that interface or its component. Network/wireless reachability may become `external`; physical/debug reachability may become `physical`. Existence of a network interface alone is not external exposure.

## Evidence

Each surface reuses evidence IDs from the CanonicalModel entities that fired the rule. No excerpts are invented.

## UNKNOWN

Authentication, encryption, privilege, and criticality that are unknown are not treated as disabled, privileged, or sensitive. Prefer false negatives over unsupported positives.

IDs: `as_<rule-id>_<target-id>`. Dedup key: rule + target + category.
