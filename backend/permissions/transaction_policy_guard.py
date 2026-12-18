"""Candidate transaction-bound API authorization.

Only trusted server-side endpoint adapters may supply route templates,
resource operations and callbacks. Never expose this executor directly
to client-controlled dispatch.
"""

from contextlib import ExitStack
from types import MappingProxyType

from fastapi import HTTPException

from backend.database.transactions import (
    read_transaction,
    write_transaction,
)

from backend.permissions import session_bound_permissions as sessions

from backend.permissions.api_policy import (
    AccessLevel,
    CredentialMode,
    Operation,
    ResourceGuard,
    ApiPolicyError,
    get_api_policy,
    role_is_eligible,
)

TRANSACTION_POLICY_VERSION = "1.0.0"


def resolve_transaction_policy(
    method,
    route_template,
    credential_mode,
):
    try:
        policy = get_api_policy(method, route_template)
    except ApiPolicyError:
        raise HTTPException(403, "Access denied") from None

    if policy.access in (
        AccessLevel.PUBLIC,
        AccessLevel.SESSION_TERMINATION,
    ):
        raise HTTPException(403, "Access denied")

    if policy.operation not in (
        Operation.READ,
        Operation.WRITE,
    ):
        raise HTTPException(403, "Access denied")

    if (
        type(credential_mode) is not CredentialMode
        or credential_mode is not policy.credentials
    ):
        raise HTTPException(401, "Authentication required")

    return policy


def require_actor(connection, token, policy):
    actor = sessions.resolve_current_actor(
        connection, token
    )

    if not role_is_eligible(policy, actor["role"]):
        raise HTTPException(403, "Access denied")

    return actor


def execute_transaction_policy(
    connection,
    token,
    *,
    method,
    route_template,
    credential_mode,
    operation,
    resource_guard=ResourceGuard.NONE,
    resource_check=None,
):
    """Execute a trusted operation inside its authorized transaction.

    Resource checks are mandatory where the registry requires them.
    Callbacks must not manage transactions, connection settings,
    session mutations, or external side effects.

    Streaming responses and deferred database operations require
    dedicated adapters and must not use this executor.
    """

    policy = resolve_transaction_policy(
        method,
        route_template,
        credential_mode,
    )

    if type(token) is not str or not token:
        raise HTTPException(401, "Authentication required")

    if connection is None or connection.in_transaction:
        raise HTTPException(503, "Operation unavailable")

    if not callable(operation):
        raise HTTPException(503, "Operation unavailable")

    if (
        type(resource_guard) is not ResourceGuard
        or resource_guard is not policy.resource_guard
    ):
        raise HTTPException(403, "Access denied")

    if policy.resource_guard is ResourceGuard.NONE:
        if resource_check is not None:
            raise HTTPException(403, "Access denied")
    elif not callable(resource_check):
        raise HTTPException(403, "Access denied")

    transaction = (
        read_transaction
        if policy.operation is Operation.READ
        else write_transaction
    )

    try:
        with ExitStack() as guard:
            with transaction(connection):

                guard.enter_context(
                    sessions.session_manager.coordination()
                )

                actor = require_actor(
                    connection, token, policy
                )

                protected_actor = MappingProxyType(
                    dict(actor)
                )

                if resource_check is not None:
                    decision = resource_check(
                        connection, protected_actor
                    )

                    if decision is not True:
                        raise HTTPException(
                            403, "Access denied"
                        )

                result = operation(
                    connection, protected_actor
                )

                confirmed = require_actor(
                    connection, token, policy
                )

                if confirmed != actor:
                    raise HTTPException(
                        403, "Access denied"
                    )

        return result

    except HTTPException as exc:

        # Preserve only explicitly supported deletion domain errors.
        # Never expose exception details or arbitrary response headers.
        if (
            method == "DELETE"
            and route_template == "/api/records/{id}"
            and resource_guard is ResourceGuard.RECORD_WRITE
        ):
            if exc.status_code == 404:
                raise HTTPException(
                    404, "Record not found"
                ) from None

            if exc.status_code == 409:
                raise HTTPException(
                    409, "Topic contains dependent records"
                ) from None

        if exc.status_code == 401:
            raise HTTPException(
                401, "Authentication required"
            ) from None

        if exc.status_code == 403:
            raise HTTPException(
                403, "Access denied"
            ) from None

        raise HTTPException(
            503, "Operation unavailable"
        ) from None

    except Exception:
        raise HTTPException(
            503, "Operation unavailable"
        ) from None
