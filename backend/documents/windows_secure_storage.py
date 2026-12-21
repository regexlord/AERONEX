"""Windows native handle protection for candidate file access."""

import os
import ctypes
import stat

from pathlib import Path
from contextlib import contextmanager, ExitStack
from ctypes import wintypes

from backend.documents.secure_storage import (
    StorageAccessError,
    validate_stored_name,
    inspect_root,
    inspect_file,
    entry_identity,
    MAX_FILE_SIZE,
)


WINDOWS_STORAGE_VERSION = "1.0.0"

GENERIC_READ = 0x80000000
FILE_READ_ATTRIBUTES = 0x0080

FILE_SHARE_READ = 0x00000001
FILE_SHARE_WRITE = 0x00000002

OPEN_EXISTING = 3

FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
FILE_FLAG_BACKUP_SEMANTICS = 0x02000000

FILE_ATTRIBUTE_DIRECTORY = 0x10
FILE_ATTRIBUTE_REPARSE_POINT = 0x400

FILE_TYPE_DISK = 1

INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value


class NativeFileInformation(ctypes.Structure):

    _fields_ = [
        ("attributes", wintypes.DWORD),
        ("creation_time", wintypes.FILETIME),
        ("access_time", wintypes.FILETIME),
        ("write_time", wintypes.FILETIME),
        ("volume_serial", wintypes.DWORD),
        ("size_high", wintypes.DWORD),
        ("size_low", wintypes.DWORD),
        ("link_count", wintypes.DWORD),
        ("index_high", wintypes.DWORD),
        ("index_low", wintypes.DWORD),
    ]


def native_api():

    if os.name != "nt":
        raise StorageAccessError("Windows runtime required")

    api = ctypes.WinDLL("kernel32", use_last_error=True)

    api.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]

    api.CreateFileW.restype = wintypes.HANDLE

    api.GetFileInformationByHandle.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(NativeFileInformation),
    ]

    api.GetFileInformationByHandle.restype = wintypes.BOOL

    api.GetFileType.argtypes = [wintypes.HANDLE]
    api.GetFileType.restype = wintypes.DWORD

    api.CloseHandle.argtypes = [wintypes.HANDLE]
    api.CloseHandle.restype = wintypes.BOOL

    return api


def validate_windows_root(root):

    root = Path(root)

    if not root.is_absolute():
        raise StorageAccessError("Absolute storage root required")

    if (
        len(root.drive) != 2
        or root.drive[1] != ":"
        or not root.drive[0].isascii()
        or not root.drive[0].isalpha()
    ):
        raise StorageAccessError("Local drive path required")

    for part in root.parts[1:]:

        if (
            part in (".", "..")
            or part.endswith((" ", "."))
            or any(
                character in '<>:"|?*'
                or ord(character) < 32
                for character in part
            )
        ):
            raise StorageAccessError("Invalid storage directory")

    return root


def native_information(api, handle):

    if api.GetFileType(handle) != FILE_TYPE_DISK:
        raise StorageAccessError("Disk handle required")

    info = NativeFileInformation()

    if not api.GetFileInformationByHandle(
        handle, ctypes.byref(info)
    ):
        raise StorageAccessError(
            "Native file information unavailable"
        )

    return info


def validate_native_information(info, *, directory):

    if info.attributes & FILE_ATTRIBUTE_REPARSE_POINT:
        raise StorageAccessError("Native reparse point rejected")

    is_directory = bool(
        info.attributes & FILE_ATTRIBUTE_DIRECTORY
    )

    if is_directory != directory:
        raise StorageAccessError("Unexpected native entry type")

    index = (
        (int(info.index_high) << 32)
        | int(info.index_low)
    )

    if index == 0:
        raise StorageAccessError("Native identity unavailable")

    if not directory:

        if info.link_count != 1:
            raise StorageAccessError("Unsafe native link count")

        size = (
            (int(info.size_high) << 32)
            | int(info.size_low)
        )

        if size > MAX_FILE_SIZE:
            raise StorageAccessError("Native file too large")

    return int(info.volume_serial), index


def open_native_handle(api, path, *, directory):

    access = (
        FILE_READ_ATTRIBUTES
        if directory else GENERIC_READ
    )

    share = (
        FILE_SHARE_READ | FILE_SHARE_WRITE
        if directory else FILE_SHARE_READ
    )

    flags = FILE_FLAG_OPEN_REPARSE_POINT

    if directory:
        flags |= FILE_FLAG_BACKUP_SEMANTICS

    handle = api.CreateFileW(
        str(path),
        access,
        share,
        None,
        OPEN_EXISTING,
        flags,
        None,
    )

    if handle in (None, INVALID_HANDLE_VALUE):
        raise StorageAccessError("Native storage open rejected")

    return handle


@contextmanager
def pinned_directory(api, path):

    handle = open_native_handle(
        api, path, directory=True
    )

    try:

        identity = validate_native_information(
            native_information(api, handle),
            directory=True,
        )

        yield handle, identity

    finally:

        api.CloseHandle(handle)


@contextmanager
def open_windows_storage_file(root, stored_name):

    name = validate_stored_name(stored_name)

    api = native_api()

    import msvcrt

    native_handle = None
    fd = None
    stream = None

    with ExitStack() as directories:

        try:

            root = validate_windows_root(root)

            initial_chain = inspect_root(root)

            pinned = []

            for path, expected_identity in initial_chain:

                handle, identity = directories.enter_context(
                    pinned_directory(api, path)
                )

                if entry_identity(path.lstat()) != expected_identity:
                    raise StorageAccessError(
                        "Directory identity changed"
                    )

                pinned.append((handle, identity))

            if inspect_root(root) != initial_chain:
                raise StorageAccessError("Storage chain changed")

            target = root / name

            initial_identity = inspect_file(target.lstat())

            native_handle = open_native_handle(
                api, target, directory=False
            )

            native_identity = validate_native_information(
                native_information(api, native_handle),
                directory=False,
            )

            fd = msvcrt.open_osfhandle(
                native_handle,
                os.O_RDONLY
                | os.O_BINARY
                | getattr(os, "O_NOINHERIT", 0),
            )

            # Ownership transferred to the CRT descriptor.
            native_handle = None

            opened_identity = inspect_file(os.fstat(fd))

            current_identity = inspect_file(target.lstat())

            if (
                opened_identity != initial_identity
                or opened_identity != current_identity
            ):
                raise StorageAccessError(
                    "Native file identity changed"
                )

            transferred_handle = msvcrt.get_osfhandle(fd)

            if validate_native_information(
                native_information(api, transferred_handle),
                directory=False,
            ) != native_identity:

                raise StorageAccessError(
                    "Native handle identity changed"
                )

            for handle, identity in pinned:

                if validate_native_information(
                    native_information(api, handle),
                    directory=True,
                ) != identity:

                    raise StorageAccessError(
                        "Pinned directory identity changed"
                    )

            if inspect_root(root) != initial_chain:
                raise StorageAccessError("Storage chain changed")

            stream = os.fdopen(fd, "rb")
            fd = None

        except BaseException as error:

            if stream is not None:
                stream.close()

            if fd is not None:
                os.close(fd)

            if native_handle is not None:
                api.CloseHandle(native_handle)

            if isinstance(
                error, (OSError, ValueError, TypeError)
            ):
                raise StorageAccessError(
                    "Native storage unavailable"
                ) from None

            raise

        try:

            yield stream

        finally:

            stream.close()
