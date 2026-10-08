from __future__ import annotations

from app.model.canonical import CanonicalModel
from app.model.enums import TestStatus
from app.model.threats import SecurityTest, TestResult
from app.security.validation.adapters import LocalModelAdapter, ValidationAdapter
from app.security.validation.safety import is_unsafe_test, rejection_reason


def execute_security_test(
    model: CanonicalModel,
    test: SecurityTest,
    adapter: ValidationAdapter | None = None,
) -> TestResult:
    if is_unsafe_test(test):
        return TestResult(
            id=f"result_{test.id}",
            test=test.id,
            status=TestStatus.error,
            observations=[rejection_reason(test)],
            artifacts=["check:safety"],
            coverage=None,
            evidence=list(test.evidence),
        )
    chosen = adapter or LocalModelAdapter()
    outcome = chosen.run(model, test)
    artifacts: list[str] = []
    for item in outcome.artifacts:
        if item not in artifacts:
            artifacts.append(item)
    return TestResult(
        id=f"result_{test.id}",
        test=test.id,
        status=outcome.status,
        observations=list(outcome.observations),
        artifacts=artifacts,
        coverage=outcome.coverage,
        evidence=list(outcome.evidence),
    )


def execute_security_tests(
    model: CanonicalModel,
    tests: list[SecurityTest],
    adapter: ValidationAdapter | None = None,
) -> list[TestResult]:
    chosen = adapter or LocalModelAdapter()
    return [execute_security_test(model, item, chosen) for item in tests]
