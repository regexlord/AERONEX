
import re
from fastapi import HTTPException

MAX_DEPTH = 10

VALID_KINDS = {
    "topic",
    "document",
    "catalog",
    "image",
    "aircraft",
    "component"
}


def normalize_code(code):
    return code.strip().upper()


def validate_code(code):
    code = normalize_code(code)

    if not re.fullmatch(
        r"[A-Z0-9]+(?:-[A-Z0-9]+){0,9}", code
    ):
        raise HTTPException(400, "Invalid hierarchical code")

    return code


def get_depth(code):
    return len(validate_code(code).split("-"))


def get_parent(code):
    code = validate_code(code)

    if "-" not in code:
        return None

    return code.rsplit("-", 1)[0]


def get_ancestors(code):
    parts = validate_code(code).split("-")

    return [
        "-".join(parts[:i])
        for i in range(1, len(parts))
    ]


def validate(x):
    validate_code(x.code)

    if not x.title.strip():
        raise HTTPException(400, "Title cannot be empty")

    if x.kind not in VALID_KINDS:
        raise HTTPException(400, "Invalid record type")



def validate_hierarchy(connection, code, kind="topic"):
    code = validate_code(code)

    if kind == "topic":
        duplicate = connection.execute(
            "SELECT id FROM records "
            "WHERE UPPER(code)=? AND kind='topic'",
            (code,)
        ).fetchone()

        if duplicate:
            raise HTTPException(
                409, "Topic code already exists"
            )

        required = get_ancestors(code)

    else:
        required = get_ancestors(code) + [code]

    for parent in required:
        exists = connection.execute(
            "SELECT id FROM records "
            "WHERE UPPER(code)=? AND kind='topic'",
            (parent,)
        ).fetchone()

        if not exists:
            raise HTTPException(
                400, "Missing topic: " + parent
            )

    return code


def get_document_id(record_id, kind):
    prefixes = {
        "document": "DOC",
        "catalog": "CAT",
        "image": "IMG",
        "aircraft": "AC",
        "component": "CMP",
        "topic": "TOP"
    }

    prefix = prefixes.get(kind, "REC")

    return f"{prefix}-{record_id:06d}"


def validate_delete(connection, record_id):
    record = connection.execute(
        "SELECT code FROM records WHERE id=?",
        (record_id,)
    ).fetchone()

    if not record:
        raise HTTPException(404, "Record not found")

    child = connection.execute(
        "SELECT id FROM records WHERE UPPER(code) LIKE ?",
        (record[0].upper() + "-%",)
    ).fetchone()

    if child:
        raise HTTPException(
            409, "Record contains child records"
        )
