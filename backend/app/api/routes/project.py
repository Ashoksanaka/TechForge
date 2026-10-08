"""POST /api/project/analyze runs deterministic architecture analysis and, when an
observed artifact is supplied, optional drift comparison. Optional AI
augmentation is never merged into deterministic collections. Findings are
candidate mismatches, not proven vulnerabilities.
"""

from typing import Annotated

from fastapi import APIRouter, Depends

from app.ai.provider import LLMProvider
from app.api.routes.analysis import get_llm_provider
from app.api.schemas.analysis import ErrorResponse
from app.api.schemas.project import ProjectAnalyzeRequest, ProjectAnalyzeResponse
from app.api.services.project import run_project_analyze

router = APIRouter(prefix="/project")


@router.post(
    "/analyze",
    response_model=ProjectAnalyzeResponse,
    responses={400: {"model": ErrorResponse}, 422: {"model": ErrorResponse}},
    summary="Analyze architecture with optional drift comparison",
    description=(
        "Runs deterministic architecture analysis and, when an observed artifact is supplied, "
        "performs optional drift comparison. Optional AI augmentation is not merged into "
        "deterministic threats, trees, or tests. drift_enabled=false means drift was not "
        "requested. drift_enabled=true with finding_count=0 means drift was performed and no "
        "known mismatches were found. Results are candidate mismatches between independently "
        "evidenced facts, not proven vulnerabilities."
    ),
)
def project_analyze(
    request: ProjectAnalyzeRequest,
    llm: Annotated[LLMProvider | None, Depends(get_llm_provider)],
) -> ProjectAnalyzeResponse:
    return run_project_analyze(request, llm)
