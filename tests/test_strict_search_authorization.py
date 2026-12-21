from types import SimpleNamespace

import pytest

from backend.permissions import batch_authorization_v9 as engine

from backend.permissions.model import PermissionScope

from backend.permissions.strict_search_authorization import (
    StrictAuthorizationError,
    authorize_strict_search_record,
)


class Cursor:
    def __init__(self, row):
        self.row = row

    def fetchone(self):
        return self.row


class Connection:
    def __init__(self, row):
        self.row = row

    def execute(self, sql, params):
        assert params == (8,)
        return Cursor(self.row)


@pytest.fixture
def context(monkeypatch):
    monkeypatch.setattr(
        engine,
        "record_identity_state",
        lambda *args: "ACTIVE",
    )

    monkeypatch.setattr(
        engine,
        "resolve_branch_identity",
        lambda connection, code: SimpleNamespace(
            code=code,
            record_id=8 if code == "ROOT-A" else 1,
        ),
    )

    return Connection((8, "document", "ROOT-A"))


def evaluate(connection, role="03", allow=(), deny=(), cache=None):
    return authorize_strict_search_record(
        connection,
        role,
        8,
        frozenset(allow),
        frozenset(deny),
        {} if cache is None else cache,
    )


KEYS = (
    (PermissionScope.RECORD, "8"),
    (PermissionScope.CATEGORY, "document"),
    (PermissionScope.BRANCH, "ROOT"),
    (PermissionScope.BRANCH, "ROOT-A"),
)


@pytest.mark.parametrize("role", ["01", "02"])
@pytest.mark.parametrize("key", KEYS)
def test_full_role(context, role, key):
    assert evaluate(context, role, deny=(key,)) is True


@pytest.mark.parametrize("key", KEYS)
def test_allow(context, key):
    assert evaluate(context, allow=(key,)) is True


@pytest.mark.parametrize("allow", KEYS)
@pytest.mark.parametrize("deny", KEYS)
def test_deny_precedence(context, allow, deny):
    assert evaluate(
        context, allow=(allow,), deny=(deny,)
    ) is False


@pytest.mark.parametrize("key", [
    (PermissionScope.RECORD, "9"),
    (PermissionScope.CATEGORY, "image"),
    (PermissionScope.BRANCH, "ROOT-B"),
    (PermissionScope.BRANCH, "ROOT-A-X"),
])
def test_unrelated_allow(context, key):
    assert evaluate(context, allow=(key,)) is False


def test_default_deny(context):
    assert evaluate(context) is False


@pytest.mark.parametrize("role", [
    None, "", "04", "admin", 1, True,
])
def test_invalid_role(context, role):
    with pytest.raises(StrictAuthorizationError):
        evaluate(context, role)


@pytest.mark.parametrize("record_id", [
    None, True, False, 0, -1, "8",
    8.0, 9223372036854775808,
])
def test_invalid_identity(context, record_id):
    with pytest.raises(StrictAuthorizationError):
        authorize_strict_search_record(
            context, "01", record_id,
            frozenset(), frozenset(), {},
        )


@pytest.mark.parametrize("state", [
    "RETIRED", "UNKNOWN", None, "",
])
@pytest.mark.parametrize("role", ["01", "02", "03"])
def test_inactive_identity(context, monkeypatch, state, role):
    monkeypatch.setattr(
        engine,
        "record_identity_state",
        lambda *args: state,
    )

    with pytest.raises(StrictAuthorizationError):
        evaluate(context, role)


@pytest.mark.parametrize("row", [
    None,
    (),
    (8, "document"),
    (9, "document", "ROOT-A"),
    (True, "document", "ROOT-A"),
    (8, None, "ROOT-A"),
    (8, "unknown", "ROOT-A"),
    (8, "document", None),
    (8, "document", ""),
    (8, "document", "root-a"),
    (8, "document", "ROOT--A"),
    (8, "document", "A" * 513),
    (8, "document", "A-B-C-D-E-F-G-H-I-J-K"),
])
@pytest.mark.parametrize("role", ["01", "02", "03"])
def test_invalid_record(context, row, role):
    context.row = row

    with pytest.raises(StrictAuthorizationError):
        evaluate(context, role)


@pytest.mark.parametrize("branch", [
    SimpleNamespace(code="OTHER", record_id=1),
    SimpleNamespace(code="ROOT", record_id=0),
    SimpleNamespace(code="ROOT", record_id=True),
    SimpleNamespace(code="ROOT", record_id="1"),
])
def test_invalid_cached_branch(context, branch):
    with pytest.raises(StrictAuthorizationError):
        evaluate(context, cache={"ROOT": branch})


@pytest.mark.parametrize("role", ["01", "02", "03"])
def test_topic_identity_mismatch(context, monkeypatch, role):
    context.row = (8, "topic", "ROOT-A")

    monkeypatch.setattr(
        engine,
        "resolve_branch_identity",
        lambda connection, code: SimpleNamespace(
            code=code,
            record_id=1,
        ),
    )

    with pytest.raises(StrictAuthorizationError):
        evaluate(context, role)


@pytest.mark.parametrize("role", ["01", "02", "03"])
@pytest.mark.parametrize("dependency", [
    "record_identity_state",
    "resolve_branch_identity",
])
def test_dependency_exception(
    context, monkeypatch, role, dependency
):
    def fail(*args):
        raise RuntimeError("Injected dependency failure")

    monkeypatch.setattr(engine, dependency, fail)

    with pytest.raises(
        RuntimeError,
        match="Injected dependency failure",
    ):
        evaluate(context, role)


@pytest.mark.parametrize("role", ["01", "02", "03"])
def test_database_exception(context, monkeypatch, role):
    def fail(*args):
        raise RuntimeError("Injected database failure")

    monkeypatch.setattr(context, "execute", fail)

    with pytest.raises(
        RuntimeError,
        match="Injected database failure",
    ):
        evaluate(context, role)


@pytest.mark.parametrize("role", ["01", "02", "03"])
@pytest.mark.parametrize("allow", [(), *[(key,) for key in KEYS]])
@pytest.mark.parametrize("deny", [(), *[(key,) for key in KEYS]])
def test_valid_decision_parity(context, role, allow, deny):
    old = engine.authorize_loaded_record(
        context,
        role,
        8,
        frozenset(allow),
        frozenset(deny),
        {},
    )

    assert evaluate(
        context, role, allow, deny
    ) is old
