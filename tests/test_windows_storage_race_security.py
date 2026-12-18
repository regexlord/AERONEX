"""Adversarial Windows storage race regression."""

import os
import sys
import threading
import subprocess

from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

import pytest

from backend.documents import windows_secure_storage as storage
from backend.documents.secure_storage import StorageAccessError


NAME = "a" * 32 + ".pdf"
PAYLOAD = b"AERONEX immutable synthetic document" * 1024
REPLACEMENT = b"Untrusted replacement"


@pytest.fixture
def location(tmp_path):

    root = tmp_path / "files"
    root.mkdir()

    target = root / NAME
    target.write_bytes(PAYLOAD)

    return root, target


OPERATIONS = (
    "write",
    "append",
    "truncate",
    "delete",
    "rename",
    "replace",
    "root_rename",
)


def mutate(root, target, operation, suffix):

    if operation == "write":

        with target.open("r+b") as handle:
            handle.write(REPLACEMENT)

    elif operation == "append":

        with target.open("ab") as handle:
            handle.write(REPLACEMENT)

    elif operation == "truncate":

        with target.open("wb"):
            pass

    elif operation == "delete":

        target.unlink()

    elif operation == "rename":

        target.rename(
            root / ("renamed_" + suffix)
        )

    elif operation == "replace":

        replacement = root / ("replacement_" + suffix)
        replacement.write_bytes(REPLACEMENT)

        os.replace(replacement, target)

    elif operation == "root_rename":

        root.rename(
            root.parent / ("moved_" + suffix)
        )

    else:

        raise AssertionError("Unknown operation")


@pytest.mark.parametrize("operation", OPERATIONS)
@pytest.mark.parametrize("workers", (1, 4, 8))
def test_concurrent_thread_mutation(
    location, operation, workers
):

    root, target = location

    barrier = threading.Barrier(workers)

    def worker(index):

        barrier.wait(timeout=10)

        try:

            mutate(
                root, target, operation, str(index)
            )

        except OSError:

            return "BLOCKED"

        return "UNEXPECTED_SUCCESS"

    with storage.open_windows_storage_file(
        root, NAME
    ) as stream:

        with ThreadPoolExecutor(
            max_workers=workers
        ) as executor:

            futures = [
                executor.submit(worker, index)
                for index in range(workers)
            ]

            results = [
                future.result(timeout=15)
                for future in futures
            ]

        assert results == ["BLOCKED"] * workers

        assert stream.read() == PAYLOAD

    assert target.read_bytes() == PAYLOAD


PROCESS_SOURCE = """
import os
import sys
from pathlib import Path

root = Path(sys.argv[1])
target = Path(sys.argv[2])
operation = sys.argv[3]

try:

    if operation == "write":

        with target.open("r+b") as handle:
            handle.write(b"replacement")

    elif operation == "append":

        with target.open("ab") as handle:
            handle.write(b"replacement")

    elif operation == "truncate":

        with target.open("wb"):
            pass

    elif operation == "delete":

        target.unlink()

    elif operation == "rename":

        target.rename(root / "renamed.tmp")

    elif operation == "replace":

        replacement = root / "replacement.tmp"
        replacement.write_bytes(b"replacement")
        os.replace(replacement, target)

    elif operation == "root_rename":

        root.rename(root.parent / "moved")

    else:

        sys.exit(3)

except OSError as error:

    print("BLOCKED", getattr(error, "winerror", None))
    sys.exit(0)

print("UNEXPECTED_SUCCESS")
sys.exit(2)
"""


@pytest.mark.parametrize("operation", OPERATIONS)
@pytest.mark.parametrize("repeat", range(3))
def test_external_process_mutation(
    location, operation, repeat
):

    root, target = location

    with storage.open_windows_storage_file(
        root, NAME
    ) as stream:

        result = subprocess.run(
            [
                sys.executable,
                "-c",
                PROCESS_SOURCE,
                str(root),
                str(target),
                operation,
            ],
            capture_output=True,
            text=True,
            timeout=15,
        )

        assert result.returncode == 0, (
            result.stdout + result.stderr
        )

        assert result.stdout.startswith("BLOCKED")

        assert stream.read() == PAYLOAD

    assert target.read_bytes() == PAYLOAD


@pytest.mark.parametrize("workers", (2, 4, 8, 16))
@pytest.mark.parametrize("repeat", range(3))
def test_parallel_read_integrity(
    location, workers, repeat
):

    root, target = location

    barrier = threading.Barrier(workers)

    def worker():

        with storage.open_windows_storage_file(
            root, NAME
        ) as stream:

            barrier.wait(timeout=15)

            result = stream.read()

        return result

    with ThreadPoolExecutor(
        max_workers=workers
    ) as executor:

        futures = [
            executor.submit(worker)
            for _ in range(workers)
        ]

        results = [
            future.result(timeout=20)
            for future in futures
        ]

    assert results == [PAYLOAD] * workers

    target.unlink()

    assert not target.exists()


@pytest.mark.parametrize("repeat", range(10))
def test_replacement_between_check_and_open(
    location, monkeypatch, repeat
):

    root, target = location

    original = storage.open_native_handle

    replacement = root / "replacement.tmp"
    replacement.write_bytes(REPLACEMENT)

    retained = root / "retained.tmp"

    injected = []

    def interrupted(api, path, *, directory):

        if not directory:

            target.rename(retained)
            replacement.rename(target)

            injected.append(True)

        return original(
            api, path, directory=directory
        )

    monkeypatch.setattr(
        storage,
        "open_native_handle",
        interrupted,
    )

    with pytest.raises(
        StorageAccessError,
        match="Native file identity changed",
    ):

        with storage.open_windows_storage_file(
            root, NAME
        ):

            pytest.fail("Replacement accepted")

    assert injected == [True]

    assert retained.read_bytes() == PAYLOAD
    assert target.read_bytes() == REPLACEMENT

    target.unlink()
    retained.unlink()


@pytest.mark.parametrize("repeat", range(10))
def test_hard_link_inserted_before_open(
    location, monkeypatch, repeat
):

    root, target = location

    original = storage.open_native_handle

    alias = root / ("b" * 32 + ".pdf")

    injected = []

    def interrupted(api, path, *, directory):

        if not directory:

            os.link(target, alias)

            injected.append(True)

        return original(
            api, path, directory=directory
        )

    monkeypatch.setattr(
        storage,
        "open_native_handle",
        interrupted,
    )

    with pytest.raises(
        StorageAccessError,
        match="Unsafe native link count",
    ):

        with storage.open_windows_storage_file(
            root, NAME
        ):

            pytest.fail("Hard link accepted")

    assert injected == [True]

    alias.unlink()
    target.unlink()


@pytest.mark.parametrize("repeat", range(10))
def test_existing_writer_race(
    location, repeat
):

    root, target = location

    opened = threading.Event()
    release = threading.Event()

    def writer():

        with target.open("r+b"):

            opened.set()

            assert release.wait(timeout=15)

    with ThreadPoolExecutor(
        max_workers=1
    ) as executor:

        future = executor.submit(writer)

        try:

            assert opened.wait(timeout=10)

            with pytest.raises(StorageAccessError):

                with storage.open_windows_storage_file(
                    root, NAME
                ):

                    pytest.fail("Existing writer accepted")

        finally:

            release.set()

        future.result(timeout=15)

    with storage.open_windows_storage_file(
        root, NAME
    ) as stream:

        assert stream.read() == PAYLOAD


@pytest.mark.parametrize("repeat", range(10))
def test_consumer_failure_releases_all_handles(
    location, repeat
):

    root, target = location

    with pytest.raises(
        RuntimeError,
        match="Synthetic consumer failure",
    ):

        with storage.open_windows_storage_file(
            root, NAME
        ) as stream:

            assert stream.read(32)

            raise RuntimeError(
                "Synthetic consumer failure"
            )

    assert stream.closed

    target.unlink()

    moved = root.parent / "moved"

    root.rename(moved)

    assert moved.is_dir()


@pytest.mark.parametrize("repeat", range(10))
def test_repeated_open_close(location, repeat):

    root, target = location

    for _ in range(20):

        with storage.open_windows_storage_file(
            root, NAME
        ) as stream:

            assert stream.read() == PAYLOAD

        assert stream.closed

    target.unlink()

    assert not target.exists()
