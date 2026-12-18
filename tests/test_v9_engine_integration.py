
import ast
from pathlib import Path

import pytest

from backend.permissions import (
    batch_authorization_v8 as old_engine,
    batch_authorization_v9 as new_engine,
    identity_rule_loader_v7 as old_loader,
    identity_rule_loader_v9 as new_loader,
    field_metadata_v3,
    batch_record_identity_v2,
)

ROOT = Path(__file__).resolve().parents[1]

def test_selected_metadata():
    assert (
        new_loader.validate_field_metadata_batch
        is field_metadata_v3.validate_field_metadata_batch
    )

def test_selected_identity():
    assert (
        new_loader.load_record_identity_states
        is batch_record_identity_v2.load_record_identity_states
    )

def test_selected_loader():
    assert (
        new_engine.load_effective_permission_rules_v9
        is new_loader.load_effective_permission_rules_v9
    )

def test_engine_version():
    assert new_engine.BATCH_AUTHORIZATION_VERSION == "9.0.0"

def test_batch_limit_preserved():
    assert (
        old_engine.MAX_BATCH_SIZE
        == new_engine.MAX_BATCH_SIZE
        == 1000
    )

def test_record_id_limit_preserved():
    assert (
        old_engine.MAX_RECORD_ID
        == new_engine.MAX_RECORD_ID
    )

def test_record_kinds_preserved():
    assert old_engine.VALID_KINDS == new_engine.VALID_KINDS

def test_code_pattern_preserved():
    assert (
        old_engine.CODE_PATTERN.pattern
        == new_engine.CODE_PATTERN.pattern
    )

def functions(source):
    return {
        node.name: ast.dump(
            node,
            include_attributes=False,
        )
        for node in ast.parse(source).body
        if isinstance(node, ast.FunctionDef)
    }

def test_decision_functions_unchanged():
    old = (
        ROOT / "backend/permissions/batch_authorization_v8.py"
    ).read_text(encoding="utf-8")

    new = (
        ROOT / "backend/permissions/batch_authorization_v9.py"
    ).read_text(encoding="utf-8")

    old = old.replace(
        "authorize_records_v8",
        "authorize_records_v9",
    ).replace(
        "load_effective_permission_rules_v7",
        "load_effective_permission_rules_v9",
    )

    assert functions(old) == functions(new)

def test_loader_validation_functions_unchanged():
    old = (
        ROOT / "backend/permissions/identity_rule_loader_v7.py"
    ).read_text(encoding="utf-8")

    new = (
        ROOT / "backend/permissions/identity_rule_loader_v9.py"
    ).read_text(encoding="utf-8")

    old = old.replace(
        "load_identity_subject_rules_v7",
        "load_identity_subject_rules_v9",
    ).replace(
        "load_effective_permission_rules_v7",
        "load_effective_permission_rules_v9",
    )

    assert functions(old) == functions(new)

@pytest.mark.parametrize("value", [
    None,
    True,
    False,
    0,
    -1,
    1.0,
    "1",
    b"1",
    [],
    {},
    2**63,
    2**100,
    1,
    100,
    2**63 - 1,
])
def test_record_id_validation_parity(value):
    assert (
        old_engine.valid_record_id(value)
        == new_engine.valid_record_id(value)
    )

@pytest.mark.parametrize("value", [
    None,
    True,
    "1",
    b"1",
    {},
    set(),
    range(10),
    tuple(range(1001)),
    list(range(1001)),
])
def test_invalid_batch_parity(value):
    for engine in (
        old_engine.authorize_records_v8,
        new_engine.authorize_records_v9,
    ):
        with pytest.raises(ValueError):
            engine(None, None, value)

def test_empty_batch_parity():
    assert (
        old_engine.authorize_records_v8(
            None, None, []
        )
        == new_engine.authorize_records_v9(
            None, None, []
        )
        == ()
    )
