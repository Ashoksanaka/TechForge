import os

import pytest

from app.ai.reasoning import analyze_threats
from tests.ai.conftest import sample_model

pytestmark = pytest.mark.skipif(not os.environ.get("NVIDIA_API_KEY"), reason="NVIDIA_API_KEY is not set")


def test_kimi_threat_reasoning_optional() -> None:
    model = sample_model()
    result = analyze_threats(model)
    assert result.provenance.provider == "nvidia"
    assert result.provenance.model
    for proposal in result.threat_proposals:
        assert 0.0 <= proposal.confidence <= 1.0
        assert all(ref in {item.id for item in model.evidence} for ref in proposal.evidence_refs)
    assert model.test_results == []
