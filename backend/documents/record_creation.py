"""Candidate V5 record creation repository.

Authorization, audit logging and physical file management
remain responsibilities of the calling service.
"""

from backend.permissions.record_id_allocator import (
    create_record_with_identity,
    require_allocator_context,
)


RECORD_CREATION_VERSION = "1.0.0"

VALID_KINDS = frozenset({
    "topic",
    "document",
    "catalog",
    "image",
    "aircraft",
    "component",
})


class RecordCreationError(ValueError):
    pass


def validate_record_fields(
    code,
    title,
    kind,
    platform,
    part,
    restricted,
):

    for name, value in (
        ("code", code),
        ("title", title),
        ("kind", kind),
        ("platform", platform),
        ("part", part),
    ):

        if type(value) is not str or "\x00" in value:
            raise RecordCreationError(
                "Invalid field: " + name
            )

    if not code.strip() or not title.strip():
        raise RecordCreationError(
            "Code and title required"
        )

    if kind not in VALID_KINDS:
        raise RecordCreationError(
            "Invalid record kind"
        )

    if type(restricted) not in (int, bool):
        raise RecordCreationError(
            "Invalid restriction flag"
        )

    if restricted not in (0, 1):
        raise RecordCreationError(
            "Invalid restriction flag"
        )


def validate_file_metadata(filename, stored):

    for value in (filename, stored):

        if (
            type(value) is not str
            or not value.strip()
            or value in (".", "..")
            or any(
                character in value
                for character in (
                    "/", "\\", ":", "\x00"
                )
            )
            or any(
                ord(character) < 32
                for character in value
            )
        ):

            raise RecordCreationError(
                "Invalid file metadata"
            )


def create_manual_record(
    connection,
    *,
    code,
    title,
    kind,
    platform="",
    part="",
    restricted=0,
):

    validate_record_fields(
        code,
        title,
        kind,
        platform,
        part,
        restricted,
    )

    return create_record_with_identity(
        connection,
        code=code,
        title=title,
        kind=kind,
        platform=platform,
        part=part,
        restricted=int(restricted),
    )


def create_uploaded_record(
    connection,
    *,
    code,
    title,
    kind,
    filename,
    stored,
    platform="",
    part="",
    restricted=0,
):

    validate_record_fields(
        code,
        title,
        kind,
        platform,
        part,
        restricted,
    )

    validate_file_metadata(filename, stored)

    return create_record_with_identity(
        connection,
        code=code,
        title=title,
        kind=kind,
        platform=platform,
        part=part,
        restricted=int(restricted),
        filename=filename,
        stored=stored,
    )


def create_seed_topics(connection, topics):

    require_allocator_context(connection)

    connection.execute(
        "SAVEPOINT aeronex_seed_topics"
    )

    try:

        result = []

        for entry in topics:

            if (
                type(entry) not in (tuple, list)
                or len(entry) != 2
            ):

                raise RecordCreationError(
                    "Invalid seed topic entry"
                )

            code, title = entry

            record_id = create_manual_record(
                connection,
                code=code,
                title=title,
                kind="topic",
            )

            result.append(record_id)

        connection.execute(
            "RELEASE aeronex_seed_topics"
        )

        return tuple(result)

    except BaseException:

        connection.execute(
            "ROLLBACK TO aeronex_seed_topics"
        )

        connection.execute(
            "RELEASE aeronex_seed_topics"
        )

        raise
