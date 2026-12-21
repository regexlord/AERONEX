"""Windows native storage security regression."""

import os
import subprocess

import pytest

from backend.documents import windows_secure_storage as storage
from backend.documents.secure_storage import StorageAccessError


NAME = "a" * 32 + ".pdf"
PAYLOAD = b"AERONEX native storage regression"


@pytest.fixture
def location(tmp_path):

    root = tmp_path / "files"
    root.mkdir()

    target = root / NAME
    target.write_bytes(PAYLOAD)

    return root, target


def test_windows_runtime():

    assert os.name == "nt"

    assert storage.native_api() is not None


def test_native_read(location):

    root, target = location

    with storage.open_windows_storage_file(root, NAME) as stream:

        assert stream.read() == PAYLOAD
        assert not stream.closed
        assert not stream.writable()

    assert stream.closed


def test_native_consumer_failure(location):

    root, target = location

    with pytest.raises(RuntimeError, match="Consumer failure"):

        with storage.open_windows_storage_file(
            root, NAME
        ) as stream:

            raise RuntimeError("Consumer failure")

    assert stream.closed

    target.unlink()

    assert not target.exists()


@pytest.mark.parametrize(
    "name",
    (
        None, False, 0, "",
        "../file.pdf",
        "..\\file.pdf",
        "C:\\file.pdf",
        NAME + ":secret",
        NAME + "::$DATA",
        NAME + ".",
        NAME + " ",
        NAME.upper(),
        "a" * 32 + ".exe",
        "a" * 32 + ".html",
        "\\\\server\\share\\file.pdf",
        "\\\\?\\C:\\file.pdf",
        NAME + "\x00",
    ),
)
def test_invalid_name(location, name):

    root, target = location

    with pytest.raises(StorageAccessError):

        with storage.open_windows_storage_file(root, name):
            pytest.fail("Invalid storage name accepted")


@pytest.mark.parametrize(
    "path",
    (
        "relative",
        "C:relative",
        "\\relative",
        "\\\\server\\share\\files",
        "\\\\?\\C:\\files",
        "\\\\.\\C:\\files",
        "C:\\files\\..\\other",
        "C:\\files\\invalid:stream",
        "C:\\files\\invalid.",
        "C:\\files\\invalid ",
    ),
)
def test_invalid_root(path):

    with pytest.raises(StorageAccessError):
        storage.validate_windows_root(path)


@pytest.mark.parametrize(
    "extension",
    (
        ".pdf", ".xml", ".docx", ".xlsx",
        ".png", ".jpg", ".jpeg", ".webp", ".txt",
    ),
)
def test_allowed_extension(location, extension):

    root, target = location

    name = "b" * 32 + extension

    (root / name).write_bytes(PAYLOAD)

    with storage.open_windows_storage_file(root, name) as stream:

        assert stream.read() == PAYLOAD


def test_missing_file(location):

    root, target = location

    target.unlink()

    with pytest.raises(StorageAccessError):

        with storage.open_windows_storage_file(root, NAME):
            pytest.fail("Missing file accepted")


def test_directory_as_file(location):

    root, target = location

    target.unlink()
    target.mkdir()

    with pytest.raises(StorageAccessError):

        with storage.open_windows_storage_file(root, NAME):
            pytest.fail("Directory accepted")


def test_hard_link(location):

    root, target = location

    alias = root / ("b" * 32 + ".pdf")

    os.link(target, alias)

    for name in (NAME, alias.name):

        with pytest.raises(StorageAccessError):

            with storage.open_windows_storage_file(root, name):
                pytest.fail("Hard link accepted")


def test_parallel_read(location):

    root, target = location

    with storage.open_windows_storage_file(root, NAME) as first:

        with storage.open_windows_storage_file(
            root, NAME
        ) as second:

            assert first.read() == PAYLOAD
            assert second.read() == PAYLOAD


@pytest.mark.parametrize(
    "operation",
    (
        "write",
        "append",
        "truncate",
        "delete",
        "rename",
        "replace",
        "root_rename",
    ),
)
def test_mutation_blocked_while_open(location, operation):

    root, target = location

    replacement = root / "replacement.tmp"
    replacement.write_bytes(b"replacement")

    renamed = root / "renamed.tmp"

    def mutate():

        if operation == "write":

            with target.open("r+b") as handle:
                handle.write(b"changed")

        elif operation == "append":

            with target.open("ab") as handle:
                handle.write(b"changed")

        elif operation == "truncate":

            with target.open("wb"):
                pass

        elif operation == "delete":
            target.unlink()

        elif operation == "rename":
            target.rename(renamed)

        elif operation == "replace":
            os.replace(replacement, target)

        elif operation == "root_rename":
            root.rename(root.parent / "moved")

    with storage.open_windows_storage_file(root, NAME) as stream:

        with pytest.raises(OSError):
            mutate()

        assert stream.read() == PAYLOAD

    assert target.read_bytes() == PAYLOAD

    target.unlink()

    assert not target.exists()


def test_existing_writer_blocks_native_read(location):

    root, target = location

    with target.open("r+b"):

        with pytest.raises(StorageAccessError):

            with storage.open_windows_storage_file(root, NAME):
                pytest.fail("Existing writer accepted")


@pytest.mark.parametrize(
    "nested",
    (False, True),
)
def test_real_junction(location, nested):

    root, target = location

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

        access_root = junction

        if nested:

            child = root / "child"
            child.mkdir()

            (child / NAME).write_bytes(PAYLOAD)

            access_root = junction / "child"

        with pytest.raises(StorageAccessError):

            with storage.open_windows_storage_file(
                access_root, NAME
            ):
                pytest.fail("Junction accepted")

    finally:

        os.rmdir(junction)


def make_info(
    *,
    attributes=0,
    links=1,
    size=0,
    index=1,
):

    info = storage.NativeFileInformation()

    info.attributes = attributes
    info.link_count = links

    info.volume_serial = 123

    info.index_high = index >> 32
    info.index_low = index & 0xffffffff

    info.size_high = size >> 32
    info.size_low = size & 0xffffffff

    return info


@pytest.mark.parametrize(
    "attributes",
    (0x400, 0x410, 0x420, 0x440, 0x1400),
)
@pytest.mark.parametrize("directory", (False, True))
def test_native_reparse_rejected(attributes, directory):

    info = make_info(attributes=attributes)

    with pytest.raises(StorageAccessError):

        storage.validate_native_information(
            info, directory=directory
        )


@pytest.mark.parametrize("links", (0, 2, 3, 100))
def test_native_link_count_rejected(links):

    info = make_info(links=links)

    with pytest.raises(StorageAccessError):

        storage.validate_native_information(
            info, directory=False
        )


@pytest.mark.parametrize(
    "size",
    (
        storage.MAX_FILE_SIZE + 1,
        2**32,
        2**40,
    ),
)
def test_native_size_rejected(size):

    info = make_info(size=size)

    with pytest.raises(StorageAccessError):

        storage.validate_native_information(
            info, directory=False
        )


@pytest.mark.parametrize(
    "size",
    (0, 1, storage.MAX_FILE_SIZE),
)
def test_native_size_boundary(size):

    info = make_info(size=size)

    assert storage.validate_native_information(
        info, directory=False
    ) == (123, 1)


def test_native_large_identity():

    info = make_info(index=2**40 + 123)

    assert storage.validate_native_information(
        info, directory=False
    ) == (123, 2**40 + 123)


def test_native_zero_identity():

    info = make_info(index=0)

    with pytest.raises(StorageAccessError):

        storage.validate_native_information(
            info, directory=False
        )


@pytest.mark.parametrize(
    "attributes,directory",
    (
        (0, True),
        (0x10, False),
    ),
)
def test_native_type_mismatch(attributes, directory):

    info = make_info(attributes=attributes)

    with pytest.raises(StorageAccessError):

        storage.validate_native_information(
            info, directory=directory
        )


def test_native_directory_identity():

    info = make_info(attributes=0x10)

    assert storage.validate_native_information(
        info, directory=True
    ) == (123, 1)


def test_failure_releases_directory_handles(
    location, monkeypatch
):

    root, target = location

    original = storage.open_native_handle

    def interrupted(api, path, *, directory):

        if not directory:
            raise StorageAccessError("Synthetic failure")

        return original(
            api, path, directory=directory
        )

    monkeypatch.setattr(
        storage, "open_native_handle", interrupted
    )

    with pytest.raises(
        StorageAccessError,
        match="Synthetic failure",
    ):

        with storage.open_windows_storage_file(root, NAME):
            pytest.fail("Open failure ignored")

    moved = root.parent / "moved"

    root.rename(moved)

    assert moved.is_dir()


def test_descriptor_conversion_failure(
    location, monkeypatch
):

    import msvcrt

    root, target = location

    def interrupted(*args, **kwargs):
        raise OSError("Synthetic descriptor failure")

    monkeypatch.setattr(
        msvcrt, "open_osfhandle", interrupted
    )

    with pytest.raises(StorageAccessError):

        with storage.open_windows_storage_file(root, NAME):
            pytest.fail("Conversion failure ignored")

    target.unlink()

    assert not target.exists()


def test_native_information_failure(
    location, monkeypatch
):

    root, target = location

    original = storage.validate_native_information

    def interrupted(info, *, directory):

        if not directory:
            raise StorageAccessError("Synthetic information failure")

        return original(info, directory=directory)

    monkeypatch.setattr(
        storage,
        "validate_native_information",
        interrupted,
    )

    with pytest.raises(StorageAccessError):

        with storage.open_windows_storage_file(root, NAME):
            pytest.fail("Information failure ignored")

    target.unlink()

    assert not target.exists()
