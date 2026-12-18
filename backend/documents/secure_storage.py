"""Protected physical file opening for the V5 candidate."""

import os
import re
import stat

from pathlib import Path
from contextlib import contextmanager


SECURE_STORAGE_VERSION = "1.0.0"

MAX_FILE_SIZE = 100 * 1024 * 1024

ALLOWED_EXTENSIONS = frozenset({
    ".pdf", ".xml", ".docx", ".xlsx",
    ".png", ".jpg", ".jpeg", ".webp", ".txt",
})

STORED_NAME_PATTERN = re.compile(
    r"[0-9a-f]{32}\.(?:pdf|xml|docx|xlsx|png|jpg|jpeg|webp|txt)",
    re.ASCII,
)

REPARSE_POINT = getattr(
    stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400
)


class StorageAccessError(RuntimeError):
    """Physical storage access rejected."""


def validate_stored_name(name):

    if (
        type(name) is not str
        or not STORED_NAME_PATTERN.fullmatch(name)
    ):
        raise StorageAccessError("Invalid storage identifier")

    return name


def reject_special_entry(info):

    if stat.S_ISLNK(info.st_mode):
        raise StorageAccessError("Unsafe storage entry")

    attributes = getattr(info, "st_file_attributes", 0)

    if attributes & REPARSE_POINT:
        raise StorageAccessError("Unsafe storage entry")


def entry_identity(info):

    if info.st_ino <= 0:
        raise StorageAccessError("Unavailable file identity")

    return info.st_dev, info.st_ino


def inspect_root(root):

    root = Path(root)

    if not root.is_absolute():
        raise StorageAccessError("Absolute storage root required")

    if ".." in root.parts:
        raise StorageAccessError("Invalid storage root")

    chain = []

    for item in reversed((root, *root.parents)):

        info = item.lstat()

        reject_special_entry(info)

        if not stat.S_ISDIR(info.st_mode):
            raise StorageAccessError("Invalid storage directory")

        chain.append((item, entry_identity(info)))

    return tuple(chain)


def inspect_file(info):

    reject_special_entry(info)

    if not stat.S_ISREG(info.st_mode):
        raise StorageAccessError("Regular file required")

    if info.st_nlink != 1:
        raise StorageAccessError("Unsafe file link count")

    if not 0 <= info.st_size <= MAX_FILE_SIZE:
        raise StorageAccessError("Invalid file size")

    return entry_identity(info)


@contextmanager
def open_storage_file(root, stored_name):

    name = validate_stored_name(stored_name)

    fd = None
    handle = None

    try:

        root = Path(root)

        initial_chain = inspect_root(root)

        target = root / name

        initial = target.lstat()

        initial_identity = inspect_file(initial)

        flags = os.O_RDONLY

        flags |= getattr(os, "O_BINARY", 0)
        flags |= getattr(os, "O_NOINHERIT", 0)
        flags |= getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0)
        flags |= getattr(os, "O_NONBLOCK", 0)

        fd = os.open(target, flags)

        opened = os.fstat(fd)

        opened_identity = inspect_file(opened)

        current = target.lstat()

        current_identity = inspect_file(current)

        if (
            initial_identity != opened_identity
            or current_identity != opened_identity
        ):
            raise StorageAccessError("Storage identity changed")

        if inspect_root(root) != initial_chain:
            raise StorageAccessError("Storage directory changed")

        handle = os.fdopen(fd, "rb")

        fd = None

    except BaseException as error:

        if handle is not None:
            handle.close()

        if fd is not None:
            os.close(fd)

        if isinstance(error, (OSError, ValueError, TypeError)):
            raise StorageAccessError(
                "Storage file unavailable"
            ) from None

        raise

    try:

        yield handle

    finally:

        handle.close()
