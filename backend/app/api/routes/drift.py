"""Drift detection compares known intended facts from architecture evidence with
known observed facts from implementation/configuration evidence. Unknown or
missing observed information is not treated as insecure. Findings are candidate
mismatches, not proven vulnerabilities.
"""

from fastapi import APIRouter

from app.api.schemas.analysis import ErrorResponse
from app.api.schemas.drift import DriftAnalyzeRequest, DriftAnalyzeResponse
from app.api.services.drift import run_drift

router = APIRouter()


@router.post(
    "/drift",
    response_model=DriftAnalyzeResponse,
    responses={400: {"model": ErrorResponse}, 422: {"model": ErrorResponse}},
    summary="Compare intended architecture with observed implementation",
    description=(
        "Observed artifacts may currently be supplied either as Mermaid or as the project's "
        "explicit configuration schema. Configuration is intentionally schema-constrained; "
        "arbitrary JSON is not interpreted. Missing or unknown configuration properties are "
        "not treated as insecure. Results are candidate mismatches between independently "
        "evidenced facts, not proven vulnerabilities."
    ),
)
def drift(request: DriftAnalyzeRequest) -> DriftAnalyzeResponse:
    return run_drift(request)
