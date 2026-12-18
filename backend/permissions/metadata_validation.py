"""Request-local permission metadata validation.

Identical raw metadata may share an immutable validated
object within one batch. No authorization decisions,
permission statuses or database results are cached.
"""

from backend.permissions.batch_metadata import (
    decode_permission_metadata,
)

from backend.permissions.permission_lifecycle import (
    PermissionLifecycleError,
)

METADATA_VALIDATION_VERSION = "1.0.0"


def canonical_metadata_key(row):

    if type(row) not in (tuple, list):
        raise PermissionLifecycleError(
            "Invalid metadata row type"
        )

    if len(row) != 8:
        raise PermissionLifecycleError(
            "Invalid metadata row length"
        )

    for index, value in enumerate(row):

        if index < 4:

            if type(value) is not str:
                raise PermissionLifecycleError(
                    "Invalid required metadata field"
                )

        elif value is not None:

            if type(value) is not str:
                raise PermissionLifecycleError(
                    "Invalid optional metadata field"
                )

    return tuple(row)


def validate_metadata_batch(rows):

    if type(rows) not in (tuple, list):
        raise PermissionLifecycleError(
            "Invalid metadata collection"
        )

    validated = {}
    result = []

    for row in rows:

        key = canonical_metadata_key(row)

        if key not in validated:

            validated[key] = (
                decode_permission_metadata(key)
            )

        result.append(validated[key])

    return tuple(result)
