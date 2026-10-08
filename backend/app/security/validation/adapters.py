from __future__ import annotations

from typing import Protocol

from app.model.canonical import CanonicalModel
from app.model.threats import SecurityTest
from app.security.validation.checks import CheckOutcome, evaluate_local_check


class ValidationAdapter(Protocol):
    """Future: simulated environment, Docker target, network sandbox, or hardware lab."""

    def run(self, model: CanonicalModel, test: SecurityTest) -> CheckOutcome: ...


class LocalModelAdapter:
    """MVP adapter: inspect CanonicalModel only. No network, hardware, or subprocess."""

    def run(self, model: CanonicalModel, test: SecurityTest) -> CheckOutcome:
        return evaluate_local_check(model, test)
