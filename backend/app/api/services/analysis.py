from __future__ import annotations

from app.ai.provider import LLMProvider
from app.ai.reasoning import run_ai_analysis
from app.api.schemas.analysis import AnalyzeRequest, AnalyzeResponse
from app.api.services.deterministic import enrich_canonical_model
from app.evaluation.evaluator import evaluate_model
from app.extraction.mermaid import parse_mermaid
from app.extraction.mermaid.parser import MermaidParseError
from app.extraction.semantic import build_canonical_model


class AnalysisError(Exception):
    def __init__(self, code: str, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code


def run_analysis(request: AnalyzeRequest, provider: LLMProvider | None = None) -> AnalyzeResponse:
    text = request.architecture.strip()
    if not text:
        raise AnalysisError("empty_architecture", "Architecture source must not be empty.")
    try:
        ir = parse_mermaid(text)
    except MermaidParseError as exc:
        raise AnalysisError(exc.code, str(exc)) from exc
    model = build_canonical_model(ir, request.artifact_name)
    enrich_canonical_model(model, run_validation=request.run_validation)
    results = list(model.test_results)
    ai_analysis = None
    evaluation = None
    if request.run_ai:
        ai_analysis = run_ai_analysis(model, provider)
        if request.run_evaluation:
            evaluation = evaluate_model(model, ai_analysis)
    return AnalyzeResponse(
        system=model.system,
        canonical_model=model,
        attack_surfaces=list(model.attack_surfaces),
        threats=list(model.threats),
        attack_trees=list(model.attack_trees),
        security_tests=list(model.security_tests),
        test_results=list(results),
        ai_analysis=ai_analysis,
        evaluation=evaluation,
    )
