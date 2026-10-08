from __future__ import annotations

from pathlib import Path

import pytest

_SAVED_GEMINI_EVAL = Path("experiments/results/gemini_gemini-3.5-flash_20260913T164519Z.json")
_SKIP_REASON = "historical Gemini experiment artifact not available in this test environment"


def historical_gemini_eval_path() -> Path:
    path = Path(__file__).resolve().parents[3] / _SAVED_GEMINI_EVAL
    if not path.is_file():
        pytest.skip(_SKIP_REASON)
    return path


_SAVED_LIVE_PILOT = Path("experiments/results/live_llm_pilot_20260918T233032Z.json")
_LIVE_SKIP_REASON = "historical Task 1.70 live LLM artifact not available in this test environment"


def historical_live_llm_pilot_path() -> Path:
    path = Path(__file__).resolve().parents[3] / _SAVED_LIVE_PILOT
    if not path.is_file():
        pytest.skip(_LIVE_SKIP_REASON)
    return path
