# Safe security-test execution

Generation (`app.security.testing`) produces **specifications** (`SecurityTest`, always `not_run`). This package **executes** those specs against the CanonicalModel and writes `TestResult` records. It does not change `SecurityTest.status`.

## Safety boundary

Only local, deterministic, non-destructive model inspection is allowed. Unsafe wording (flash/install firmware, flood until crash, `/dev/tty`, `/dev/i2c`, credential dump, auth bypass, arbitrary command/code) yields `error` and is not executed. There is no subprocess, socket, HTTP, MQTT, serial, JTAG, or firmware tool.

Hardware and network execution is excluded so UNKNOWN architecture properties are not turned into live attacks, and so results stay reproducible in CI.

## Status

- `passed` — explicit evidence satisfies the assertion (e.g. `authenticated=enabled`)
- `failed` — explicit evidence contradicts it (`disabled`)
- `inconclusive` — evidence missing or `unknown`; never treated as pass or fail
- `error` — unsafe or otherwise not executable
- `not_applicable` — the test does not apply to the target (not used for UNKNOWN)

## Evidence, coverage, artifacts

Results reuse evidence IDs from the test and the evaluated interface, surface, store, or `SecurityProperty`. Coverage is **security-model evidence coverage**: `1.0` when one explicit property decides pass/fail, `0.0` when unknown/missing. Artifacts are identifiers only (`interface:…`, `check:authentication`), never secrets.

## Adapters

`ValidationAdapter` is a hook for a future simulated environment, Docker target, network sandbox, or hardware lab. MVP implements `LocalModelAdapter` only.
