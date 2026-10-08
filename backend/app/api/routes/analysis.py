from typing import Annotated

from fastapi import APIRouter, Depends

from app.ai.provider import LLMProvider
from app.api.schemas.analysis import AnalyzeRequest, AnalyzeResponse, ErrorResponse
from app.api.services.analysis import run_analysis

router = APIRouter()


def get_llm_provider() -> LLMProvider | None:
    """Default: let run_ai_analysis select the configured provider. Tests override this."""
    return None


@router.post(
    "/analyze",
    response_model=AnalyzeResponse,
    responses={400: {"model": ErrorResponse}, 500: {"model": ErrorResponse}},
    summary="Analyze a Mermaid architecture",
    description=(
        "Parse Mermaid into a CanonicalModel and run the deterministic security pipeline. "
        "Optional flags run local model-based validation, AI proposals (never merged into threats), "
        "and evaluation of those proposals. Architecture text is parsed only; it is not executed "
        "and cannot load files."
    ),
)
def analyze(
    request: AnalyzeRequest,
    provider: Annotated[LLMProvider | None, Depends(get_llm_provider)],
) -> AnalyzeResponse:
    return run_analysis(request, provider)
