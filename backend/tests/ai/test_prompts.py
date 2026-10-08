from app.ai.prompts import ATTACK_PATH_PROMPT_V1, SECURITY_TEST_PROMPT_V1, THREAT_REASONING_PROMPT_V1


def test_attack_path_prompt_specifies_array_types() -> None:
    assert "steps (non-empty array of strings)" in ATTACK_PATH_PROMPT_V1
    assert "assumptions (array of strings)" in ATTACK_PATH_PROMPT_V1
    assert "evidence_refs (array of existing evidence ID strings)" in ATTACK_PATH_PROMPT_V1
    assert "logic (AND|OR)" in ATTACK_PATH_PROMPT_V1


def test_security_test_prompt_specifies_array_types() -> None:
    assert "inputs (array of strings)" in SECURITY_TEST_PROMPT_V1
    assert "expected_behavior (string)" in SECURITY_TEST_PROMPT_V1
    assert "evidence_refs (array of existing evidence ID strings)" in SECURITY_TEST_PROMPT_V1
    assert "type (fuzz|property|unit|integration|static|dynamic)" in SECURITY_TEST_PROMPT_V1
    assert "assumptions" not in SECURITY_TEST_PROMPT_V1


def test_threat_prompt_still_specifies_array_types() -> None:
    assert "assumptions (array of strings)" in THREAT_REASONING_PROMPT_V1
    assert "evidence_refs (array of existing evidence IDs)" in THREAT_REASONING_PROMPT_V1
