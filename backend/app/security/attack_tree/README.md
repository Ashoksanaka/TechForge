# Attack-tree generation

Builds one logical attack tree per candidate threat. Trees describe **possible paths**, not proven exploits or vulnerabilities.

## Relationship to threats

`AttackTree.threat` is the threat id. Surfaces and threats are produced by the existing detectors; this module does not invent new threats.

## Node types and logic

- `goal`: root outcome
- `action`: attacker step
- `condition`: prerequisite or model fact
- `AND`: every child is required
- `OR`: any child independently suffices

Logic is only used where the relationship is real (e.g. firmware update needs reach **and** deliver; spoofing can steal credentials **or** compromise identity).

## Patterns

STRIDE: spoofing, tampering, information disclosure, DoS, plus elevation/repudiation only when those threats already exist. Embedded: JTAG/debug, UART, firmware update/storage, peripheral bus.

Inferred steps (physical access, bypassing unstated checks) use lower node confidence and reuse threat evidence IDs without claiming the architecture stated the step.

## Scores

`confidence` is confidence that the tree is a plausible path representation (~0.55), not exploitability. `feasibility_score` is required by the CanonicalModel; **0.0 means insufficient information to estimate**, not a CVSS or success probability. UNKNOWN auth/encryption/exposure does not raise feasibility.
