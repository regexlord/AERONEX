from __future__ import annotations

import hashlib
import json
import re


class AuditIntegrityError(RuntimeError):
    pass


GENESIS = "0" * 64

DIGEST = re.compile(r"[0-9a-f]{64}\Z")

AUDIT_COLUMNS = (
    "event_id",
    "timestamp",
    "user_id",
    "username",
    "role",
    "module",
    "action",
    "target_type",
    "target_id",
    "old_value",
    "new_value",
    "result",
    "details",
)


def canonical_record(record):

    if type(record) is not dict:
        raise AuditIntegrityError("Invalid audit record")

    if set(record) != set(AUDIT_COLUMNS):
        raise AuditIntegrityError("Audit column mismatch")

    if (
        type(record["event_id"]) is not str
        or not record["event_id"]
    ):
        raise AuditIntegrityError("Invalid event identity")

    for value in record.values():

        if value is not None and type(value) is not str:
            raise AuditIntegrityError("Invalid audit value")

    return json.dumps(
        record,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False
    ).encode("utf-8")


def event_digest(previous, sequence, record):

    if (
        type(previous) is not str
        or DIGEST.fullmatch(previous) is None
    ):
        raise AuditIntegrityError("Invalid previous digest")

    if (
        type(sequence) is not int
        or sequence < 1
        or sequence >= 2**63
    ):
        raise AuditIntegrityError("Invalid chain sequence")

    payload = canonical_record(record)

    return hashlib.sha256(
        b"AERONEX-AUDIT-CHAIN-V1\x00"
        + bytes.fromhex(previous)
        + sequence.to_bytes(8, "big")
        + len(payload).to_bytes(8, "big")
        + payload
    ).hexdigest()


def read_audit_records(connection):

    columns = ", ".join(AUDIT_COLUMNS)

    rows = connection.execute(
        f"SELECT {columns} FROM main.audit_logs "
        "ORDER BY rowid"
    )

    for row in rows:
        yield dict(zip(AUDIT_COLUMNS, row))


def build_chain(records):

    previous = GENESIS
    seen = set()

    for sequence, record in enumerate(records, 1):

        digest = event_digest(
            previous,
            sequence,
            record
        )

        identity = record["event_id"]

        if identity in seen:
            raise AuditIntegrityError("Duplicate event identity")

        seen.add(identity)

        yield (
            sequence,
            identity,
            previous,
            digest
        )

        previous = digest


def verify_chain(records, entries, expected_head=None):

    from itertools import zip_longest

    sentinel = object()

    head = GENESIS
    count = 0

    for calculated, stored in zip_longest(
        build_chain(records),
        entries,
        fillvalue=sentinel
    ):

        if calculated is sentinel or stored is sentinel:
            raise AuditIntegrityError("Chain length mismatch")

        if calculated != tuple(stored):
            raise AuditIntegrityError("Chain entry mismatch")

        count += 1
        head = calculated[3]

    if expected_head is not None and head != expected_head:
        raise AuditIntegrityError("Chain head mismatch")

    return count, head
