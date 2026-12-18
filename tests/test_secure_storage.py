"""Physical storage security regression."""

import os
import stat
import subprocess

from types import SimpleNamespace

import pytest

from backend.documents import secure_storage as storage


NAME = "a" * 32 + ".pdf"
PAYLOAD = b"synthetic aeronex test content"


@pytest.fixture
def location(tmp_path):

    root = tmp_path / "files"
    root.mkdir()

    target = root / NAME
    target.write_bytes(PAYLOAD)

    return root, target


@pytest.mark.parametrize(
    "extension",
    sorted(storage.ALLOWED_EXTENSIONS),
)
@pytest.mark.parametrize("character", ("0", "a", "f"))
def test_valid_storage_names(extension, character):

    name = character * 32 + extension

    assert storage.validate_stored_name(name) == name


@pytest.mark.parametrize(
    "name",
    (
        None, True, False, 0, 1, b"file.pdf",
        "", ".", "..", "file.pdf",
        "../file.pdf", "..\\file.pdf",
        "/file.pdf", "\\file.pdf",
        "C:\\file.pdf", "C:file.pdf",
        "\\\\server\\share\\file.pdf",
        "\\\\?\\C:\\file.pdf",
        "\\\\.\\C:\\file.pdf",
        "CON", "NUL", "COM1", "LPT1",
        "a" * 32 + ".exe",
        "a" * 32 + ".html",
        "a" * 32 + ".svg",
        "a" * 32 + ".js",
        "a" * 32 + ".PDF",
        "A" * 32 + ".pdf",
        "a" * 31 + ".pdf",
        "a" * 33 + ".pdf",
        "g" * 32 + ".pdf",
        NAME + " ",
        NAME + ".",
        NAME + "\n",
        NAME + "\r",
        NAME + "\x00",
        NAME + ":secret",
        NAME + "::$DATA",
        NAME + "/other",
        NAME + "\\other",
        NAME + "?download=1",
        NAME + "#fragment",
        "%2e%2e%2f" + NAME,
        "%252e%252e" + NAME,
        "\u202e" + NAME,
        "\uff41" * 32 + ".pdf",
        " " + NAME,
        "folder/" + NAME,
        "folder\\" + NAME,
    ),
)
def test_invalid_names(name):

    with pytest.raises(storage.StorageAccessError):
        storage.validate_stored_name(name)


def test_read_and_close(location):

    root, target = location

    with storage.open_storage_file(root, NAME) as handle:

        assert handle.read() == PAYLOAD
        assert not handle.closed
        assert not handle.writable()

    assert handle.closed


def test_consumer_failure_closes_handle(location):

    root, target = location

    with pytest.raises(RuntimeError, match="Consumer failure"):

        with storage.open_storage_file(root, NAME) as handle:

            raise RuntimeError("Consumer failure")

    assert handle.closed


def test_missing_file(location):

    root, target = location

    target.unlink()

    with pytest.raises(storage.StorageAccessError):

        with storage.open_storage_file(root, NAME):
            pytest.fail("Missing file opened")


def test_directory_as_file(location):

    root, target = location

    target.unlink()
    target.mkdir()

    with pytest.raises(storage.StorageAccessError):

        with storage.open_storage_file(root, NAME):
            pytest.fail("Directory opened")


def test_relative_root():

    with pytest.raises(storage.StorageAccessError):

        with storage.open_storage_file("relative", NAME):
            pytest.fail("Relative root accepted")


def test_missing_root(tmp_path):

    with pytest.raises(storage.StorageAccessError):

        with storage.open_storage_file(
            tmp_path / "missing", NAME
        ):
            pytest.fail("Missing root accepted")


def test_parent_traversal_root(location):

    root, target = location

    with pytest.raises(storage.StorageAccessError):

        with storage.open_storage_file(
            root / ".." / root.name, NAME
        ):
            pytest.fail("Traversal root accepted")


def test_real_hard_link(location):

    root, target = location

    alias = root / ("b" * 32 + ".pdf")

    os.link(target, alias)

    for name in (NAME, alias.name):

        with pytest.raises(storage.StorageAccessError):

            with storage.open_storage_file(root, name):
                pytest.fail("Hard link accepted")


@pytest.mark.parametrize(
    "size",
    (
        -1,
        storage.MAX_FILE_SIZE + 1,
        storage.MAX_FILE_SIZE * 2,
    ),
)
def test_size_rejection(size):

    info = SimpleNamespace(
        st_mode=stat.S_IFREG,
        st_nlink=1,
        st_size=size,
        st_dev=1,
        st_ino=1,
        st_file_attributes=0,
    )

    with pytest.raises(storage.StorageAccessError):
        storage.inspect_file(info)


@pytest.mark.parametrize(
    "size", (0, 1, storage.MAX_FILE_SIZE)
)
def test_valid_size_boundary(size):

    info = SimpleNamespace(
        st_mode=stat.S_IFREG,
        st_nlink=1,
        st_size=size,
        st_dev=1,
        st_ino=1,
        st_file_attributes=0,
    )

    assert storage.inspect_file(info) == (1, 1)


@pytest.mark.parametrize(
    "mode",
    (
        stat.S_IFDIR,
        stat.S_IFLNK,
        stat.S_IFIFO,
        stat.S_IFSOCK,
        stat.S_IFCHR,
        stat.S_IFBLK,
    ),
)
def test_special_file_types(mode):

    info = SimpleNamespace(
        st_mode=mode,
        st_nlink=1,
        st_size=0,
        st_dev=1,
        st_ino=1,
        st_file_attributes=0,
    )

    with pytest.raises(storage.StorageAccessError):
        storage.inspect_file(info)


@pytest.mark.parametrize(
    "attributes",
    (0x400, 0x410, 0x420, 0x440, 0x1400),
)
@pytest.mark.parametrize(
    "mode", (stat.S_IFREG, stat.S_IFDIR)
)
def test_reparse_attribute_rejected(attributes, mode):

    info = SimpleNamespace(
        st_mode=mode,
        st_file_attributes=attributes,
    )

    with pytest.raises(storage.StorageAccessError):
        storage.reject_special_entry(info)


def test_missing_identity_rejected():

    info = SimpleNamespace(st_dev=1, st_ino=0)

    with pytest.raises(storage.StorageAccessError):
        storage.entry_identity(info)


def test_file_replacement_during_open(
    location, monkeypatch
):

    root, target = location

    original_open = os.open

    replacement = root / "replacement.tmp"
    replacement.write_bytes(b"replacement content")

    retained = root / "original.tmp"

    def interrupted(path, flags, *args, **kwargs):

        target.rename(retained)
        replacement.rename(target)

        return original_open(
            path, flags, *args, **kwargs
        )

    monkeypatch.setattr(storage.os, "open", interrupted)

    with pytest.raises(
        storage.StorageAccessError,
        match="Storage identity changed",
    ):

        with storage.open_storage_file(root, NAME):
            pytest.fail("Replacement file accepted")


def test_directory_identity_change(
    location, monkeypatch
):

    root, target = location

    original = storage.inspect_root
    calls = []

    def interrupted(path):

        chain = original(path)

        calls.append(True)

        if len(calls) == 2:

            return chain[:-1] + (
                (chain[-1][0], (-1, -1)),
            )

        return chain

    monkeypatch.setattr(
        storage, "inspect_root", interrupted
    )

    with pytest.raises(
        storage.StorageAccessError,
        match="Storage directory changed",
    ):

        with storage.open_storage_file(root, NAME):
            pytest.fail("Changed root accepted")


def test_open_failure(location, monkeypatch):

    root, target = location

    def interrupted(*args, **kwargs):
        raise PermissionError("Synthetic open failure")

    monkeypatch.setattr(storage.os, "open", interrupted)

    with pytest.raises(
        storage.StorageAccessError,
        match="Storage file unavailable",
    ):

        with storage.open_storage_file(root, NAME):
            pytest.fail("Open failure ignored")


def test_real_symlink(location):

    root, target = location

    alias = root / ("b" * 32 + ".pdf")

    try:

        alias.symlink_to(target)

    except OSError as error:

        if (
            os.name == "nt"
            and getattr(error, "winerror", None) == 1314
        ):

            pytest.skip(
                "Windows symlink privilege unavailable"
            )

        raise

    with pytest.raises(storage.StorageAccessError):

        with storage.open_storage_file(root, alias.name):
            pytest.fail("Symlink accepted")


def test_real_directory_junction(location):

    root, target = location

    if os.name != "nt":
        pytest.skip("Windows junction test")

    junction = root.parent / "junction"

    result = subprocess.run(
        [
            "cmd.exe", "/d", "/c", "mklink", "/J",
            str(junction), str(root),
        ],
        capture_output=True,
        text=True,
    )

    assert result.returncode == 0, (
        result.stdout + result.stderr
    )

    try:

        with pytest.raises(storage.StorageAccessError):

            with storage.open_storage_file(junction, NAME):
                pytest.fail("Junction accepted")

    finally:

        os.rmdir(junction)
