"""Deterministic evaluation of CanonicalModel baseline vs AI proposals."""

from app.evaluation.drift_scenarios import list_drift_scenarios, run_drift_scenario
from app.evaluation.baseline import generate_baseline_report
from app.evaluation.evaluator import evaluate_model
from app.evaluation.experiment import ExperimentResult, run_experiment, run_experiments
from app.evaluation.gateway import evaluate_gateway
from app.evaluation.metrics import EvaluationReport
from app.evaluation.project_evaluation import evaluate_project_scenario
from app.evaluation.reports import format_summary, report_to_json

__all__ = [
    "EvaluationReport",
    "ExperimentResult",
    "evaluate_gateway",
    "evaluate_model",
    "evaluate_project_scenario",
    "format_summary",
    "generate_baseline_report",
    "list_drift_scenarios",
    "report_to_json",
    "run_drift_scenario",
    "run_end_to_end_benchmark",
    "run_experiment",
    "run_experiments",
]


def __getattr__(name: str):
    if name == "run_end_to_end_benchmark":
        from app.evaluation.end_to_end import run_end_to_end_benchmark

        return run_end_to_end_benchmark
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
