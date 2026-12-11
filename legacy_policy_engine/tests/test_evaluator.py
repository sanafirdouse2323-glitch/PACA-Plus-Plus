import pytest

from paca import evaluate_policy
from paca.ast import Expression, Policy
from paca.evaluator_asp import _compare
from paca.fuzzer import PolicyEngine as RegisteredPolicyEngine


def test_evaluate_policy_permit_when_conditions_match():
    policy_text = "permit readFile when user.role == admin and user.department == engineering"
    context = {"user": {"role": "admin", "department": "engineering"}}

    result = evaluate_policy(policy_text, context)

    assert result.decision == "permit"
    assert result.passed is True
    assert result.matched_conditions == 2


def test_evaluate_policy_deny_when_conditions_fail():
    policy_text = "permit readFile when user.role == admin and user.department == engineering"
    context = {"user": {"role": "user", "department": "finance"}}

    result = evaluate_policy(policy_text, context)

    assert result.decision == "deny"
    assert result.passed is False


def test_evaluate_policy_with_flattened_context_keys():
    policy_text = "deny writeFile when user.role != admin"
    context = {"user.role": "guest"}

    result = evaluate_policy(policy_text, context)

    assert result.decision == "deny"
    assert result.passed is True


def test_registered_policy_engine_evaluates_and_compiles_policies():
    engine = RegisteredPolicyEngine(
        ["permit readFile when user.role == admin"],
        name="registered-policies",
    )

    result = engine.evaluate({"user": {"role": "admin"}})

    assert result.decision == "permit"
    assert result.passed is True
    assert engine.compile()[0]["action"] == "readFile"
    assert engine.to_policy_set().name == "registered-policies"



def test_matches_operator_supports_regular_expression_within_limits():
    assert _compare("report-42", "matches", r"^report-[0-9]+$") is True
    assert _compare("report-x", "matches", r"^report-[0-9]+$") is False


def test_matches_operator_rejects_oversized_pattern_and_input():
    with pytest.raises(ValueError, match="pattern exceeds"):
        _compare("value", "matches", "a" * 257)
    with pytest.raises(ValueError, match="input exceeds"):
        _compare("a" * 8193, "matches", "a")


def test_matches_operator_rejects_non_string_operands():
    with pytest.raises(ValueError, match="pattern must be a string"):
        _compare("value", "matches", 123)
    with pytest.raises(ValueError, match="input must be a string"):
        _compare(object(), "matches", "value")


def test_matches_operator_uses_linear_time_engine_for_nested_quantifiers():
    assert _compare("a" * 8191 + "!", "matches", r"^(a+)+$") is False


def test_matches_operator_rejects_backtracking_only_constructs():
    with pytest.raises(ValueError, match="invalid or unsupported"):
        _compare("report-42", "matches", r"(?=report-)report-[0-9]+")
    with pytest.raises(ValueError, match="invalid or unsupported"):
        _compare("aa", "matches", r"^(a)\1$")


def test_regex_evaluation_error_propagates_instead_of_returning_a_permit():
    policy = Policy(
        name="invalid-regex",
        action="readFile",
        effect="permit",
        expressions=[
            Expression(
                entity="user",
                attribute="name",
                operator="matches",
                value=r"(?=admin)admin",
            )
        ],
    )

    with pytest.raises(ValueError, match="invalid or unsupported"):
        evaluate_policy(policy, {"user": {"name": "admin"}})
