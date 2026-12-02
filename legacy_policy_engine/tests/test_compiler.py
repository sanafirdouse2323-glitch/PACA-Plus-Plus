from paca.ast import Expression, Policy
from pathlib import Path

import pytest

from paca.compiler import parse_policy_file as parse_compiler_policy_file
from paca.parser import (
    MAX_POLICY_FILE_BYTES,
    parse_policy,
    parse_policy_file,
)


def test_parse_policy_basic_expression():
    policy = parse_policy(
        "permit readFile when user.role == admin and user.department == engineering"
    )

    assert policy.effect == "permit"
    assert policy.action == "readFile"
    assert len(policy.expressions) == 2
    assert policy.expressions[0].entity == "user"
    assert policy.expressions[0].attribute == "role"
    assert policy.expressions[0].value == "admin"
    assert policy.expressions[1].attribute == "department"


def test_construct_policy_directly():
    expr = Expression(entity="user", attribute="role", operator="==", value="admin")
    policy = Policy(name="AdminPolicy", action="readFile", expressions=[expr], effect="permit")

    assert policy.name == "AdminPolicy"
    assert policy.action == "readFile"
    assert policy.effect == "permit"
    assert policy.expressions[0].attribute == "role"



@pytest.mark.parametrize("file_parser", [parse_policy_file, parse_compiler_policy_file])
def test_policy_file_parsers_reject_oversized_input(tmp_path: Path, file_parser):
    policy_file = tmp_path / "oversized.policy"
    policy_file.write_bytes(b"x" * (MAX_POLICY_FILE_BYTES + 1))

    with pytest.raises(ValueError, match="policy file exceeds 1 MiB limit"):
        file_parser(str(policy_file))


@pytest.mark.parametrize("file_parser", [parse_policy_file, parse_compiler_policy_file])
def test_policy_file_parsers_accept_bounded_valid_input(tmp_path: Path, file_parser):
    policy_file = tmp_path / "valid.policy"
    policy_file.write_text("permit readFile when user.role == admin", encoding="utf-8")

    policy = file_parser(str(policy_file))

    assert policy.effect == "permit"
    assert policy.action == "readFile"
