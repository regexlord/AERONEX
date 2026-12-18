import pytest

from urllib.parse import unquote
from backend.database.provider import sqlite3

from backend.documents.secure_storage import MAX_FILE_SIZE
from backend.documents.http_file_policy import (
    MIME_TYPES,
    INLINE_EXTENSIONS,
    FilePolicyError,
    build_file_response_policy,
    require_unique_file_binding,
)

TOKEN = "a" * 32

def policy(filename="manual.pdf", extension=".pdf",
           size=12, mode="preview"):
    return build_file_response_policy(
        TOKEN + extension,
        filename,
        size,
        mode=mode,
    )

@pytest.mark.parametrize("extension", sorted(MIME_TYPES))
@pytest.mark.parametrize("mode", ["preview", "download"])
def test_mime_disposition(extension, mode):
    result = policy(
        filename="manual" + extension,
        extension=extension,
        mode=mode,
    )

    assert result.media_type == MIME_TYPES[extension]

    expected = (
        "inline"
        if mode == "preview" and extension in INLINE_EXTENSIONS
        else "attachment"
    )

    assert result.as_headers()["Content-Disposition"].startswith(
        expected + ";"
    )

@pytest.mark.parametrize("filename", [
    "Bakim kilavuzu.pdf",
    "\u0130\u00e7erik.pdf",
    "\u0420\u0443\u043a\u043e\u0432\u043e\u0434\u0441\u0442\u0432\u043e.pdf",
    "\u822a\u7a7a.pdf",
    "O'Brien.pdf",
    "100% complete.pdf",
    "manual; revision=2.pdf",
    "manual.PDF",
])
def test_unicode_filename(filename):
    value = policy(filename=filename).as_headers()[
        "Content-Disposition"
    ]

    assert value.isascii()
    assert 'filename="document.pdf"' in value

    encoded = value.split("filename*=UTF-8''", 1)[1]

    assert unquote(encoded) == filename

@pytest.mark.parametrize("filename", [
    None, 1, True, "", " ", " manual.pdf",
    "manual.pdf ", "../manual.pdf",
    "..\\manual.pdf", "C:\\manual.pdf",
    "/manual.pdf", "manual.pdf:secret",
    "manual\r\nX-Test: injected.pdf",
    "manual\n.pdf", "manual\r.pdf",
    "manual\t.pdf", "manual\x00.pdf",
    "manual\x7f.pdf", "manual\u202e.pdf",
    "manual\u200b.pdf", "manual\ud800.pdf",
    'manual".pdf', "manual?.pdf",
    "manual*.pdf", "manual<.pdf",
    "manual>.pdf", "manual|.pdf",
    "CON.pdf", "NUL.pdf", "COM1.pdf",
    "LPT9.pdf", "COM\u00b9.pdf",
    "manual.pdf.", "manual.exe",
    "manual", ".pdf",
    "a" * 256 + ".pdf",
])
def test_unsafe_filename(filename):
    with pytest.raises(FilePolicyError):
        policy(filename=filename)

@pytest.mark.parametrize("mode", [
    None, True, 1, "", "inline",
    "attachment", "PREVIEW", "download ",
])
def test_invalid_mode(mode):
    with pytest.raises(FilePolicyError):
        policy(mode=mode)

@pytest.mark.parametrize("size", [
    None, True, False, -1, 1.0,
    "12", MAX_FILE_SIZE + 1,
])
def test_invalid_size(size):
    with pytest.raises(FilePolicyError):
        policy(size=size)

@pytest.mark.parametrize("size", [0, 1, 1024, MAX_FILE_SIZE])
def test_size_boundary(size):
    assert policy(size=size).as_headers()[
        "Content-Length"
    ] == str(size)

@pytest.mark.parametrize("stored", [
    None, "", "manual.pdf", "../manual.pdf",
    TOKEN + ".exe", TOKEN + ".html",
    TOKEN + ".pdf:stream",
    TOKEN.upper() + ".pdf",
    TOKEN + ".pdf.",
])
def test_invalid_storage_identifier(stored):
    with pytest.raises(FilePolicyError):
        build_file_response_policy(
            stored, "manual.pdf", 1, mode="preview"
        )

@pytest.mark.parametrize("extension", sorted(MIME_TYPES))
def test_security_headers(extension):
    headers = policy(
        filename="manual" + extension,
        extension=extension,
    ).as_headers()

    assert "no-store" in headers["Cache-Control"]
    assert "private" in headers["Cache-Control"]
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["Pragma"] == "no-cache"
    assert headers["Expires"] == "0"
    assert headers["Referrer-Policy"] == "no-referrer"
    assert headers["Cross-Origin-Resource-Policy"] == "same-origin"
    assert headers["X-Frame-Options"] == "SAMEORIGIN"
    assert headers["Accept-Ranges"] == "none"
    assert "ETag" not in headers
    assert "Last-Modified" not in headers

    assert TOKEN not in str(headers)

@pytest.fixture
def binding_db():
    connection = sqlite3.connect(":memory:")
    connection.execute("PRAGMA foreign_keys=ON")

    connection.execute("""
        CREATE TABLE records (
            id INTEGER PRIMARY KEY,
            stored TEXT,
            filename TEXT,
            kind TEXT
        )
    """)

    connection.execute("""
        CREATE TABLE s1000d_media (
            id TEXT PRIMARY KEY,
            stored TEXT
        )
    """)

    connection.commit()
    connection.execute("BEGIN IMMEDIATE")

    connection.execute(
        "INSERT INTO records VALUES(?,?,?,?)",
        (1, TOKEN + ".pdf", "manual.pdf", "document"),
    )

    try:
        yield connection
    finally:
        connection.rollback()
        connection.close()

def test_unique_binding(binding_db):
    assert require_unique_file_binding(
        binding_db, 1, TOKEN + ".pdf"
    ) == "manual.pdf"

@pytest.mark.parametrize("stored", [
    TOKEN + ".pdf",
    TOKEN.upper() + ".pdf",
    TOKEN + ".PDF",
])
def test_duplicate_binding(binding_db, stored):
    binding_db.execute(
        "INSERT INTO records VALUES(?,?,?,?)",
        (2, stored, "other.pdf", "document"),
    )

    with pytest.raises(FilePolicyError):
        require_unique_file_binding(
            binding_db, 1, TOKEN + ".pdf"
        )

@pytest.mark.parametrize("stored", [
    TOKEN + ".pdf",
    TOKEN.upper() + ".pdf",
    TOKEN + ".PDF",
])
def test_cross_module_binding(binding_db, stored):
    binding_db.execute(
        "INSERT INTO s1000d_media VALUES(?,?)",
        ("media-1", stored),
    )

    with pytest.raises(FilePolicyError):
        require_unique_file_binding(
            binding_db, 1, TOKEN + ".pdf"
        )

@pytest.mark.parametrize("record_id", [
    None, True, False, 0, -1, 2,
    "1", 1.0, 9223372036854775808,
])
def test_invalid_binding_record(binding_db, record_id):
    with pytest.raises(FilePolicyError):
        require_unique_file_binding(
            binding_db, record_id, TOKEN + ".pdf"
        )

@pytest.mark.parametrize("kind", [
    "document", "catalog", "image",
    "aircraft", "component",
])
def test_valid_binding_kind(binding_db, kind):
    binding_db.execute(
        "UPDATE records SET kind=? WHERE id=1",
        (kind,),
    )

    assert require_unique_file_binding(
        binding_db, 1, TOKEN + ".pdf"
    ) == "manual.pdf"

@pytest.mark.parametrize("kind", [
    "topic", None, "", "unknown",
])
def test_invalid_binding_kind(binding_db, kind):
    binding_db.execute(
        "UPDATE records SET kind=? WHERE id=1",
        (kind,),
    )

    with pytest.raises(FilePolicyError):
        require_unique_file_binding(
            binding_db, 1, TOKEN + ".pdf"
        )

@pytest.mark.parametrize("filename", [
    None, "", "../manual.pdf",
    "manual.exe", "manual\r\n.pdf",
])
def test_invalid_binding_filename(binding_db, filename):
    binding_db.execute(
        "UPDATE records SET filename=? WHERE id=1",
        (filename,),
    )

    with pytest.raises(FilePolicyError):
        require_unique_file_binding(
            binding_db, 1, TOKEN + ".pdf"
        )

def test_idle_connection_rejected(binding_db):
    binding_db.commit()

    with pytest.raises(FilePolicyError):
        require_unique_file_binding(
            binding_db, 1, TOKEN + ".pdf"
        )

def test_foreign_keys_disabled(binding_db):
    binding_db.commit()
    binding_db.execute("PRAGMA foreign_keys=OFF")
    binding_db.execute("BEGIN")

    with pytest.raises(FilePolicyError):
        require_unique_file_binding(
            binding_db, 1, TOKEN + ".pdf"
        )

def test_missing_media_table(binding_db):
    binding_db.execute("DROP TABLE s1000d_media")

    with pytest.raises(FilePolicyError):
        require_unique_file_binding(
            binding_db, 1, TOKEN + ".pdf"
        )

def test_missing_record(binding_db):
    binding_db.execute("DELETE FROM records")

    with pytest.raises(FilePolicyError):
        require_unique_file_binding(
            binding_db, 1, TOKEN + ".pdf"
        )

def test_noncanonical_stored_name(binding_db):
    binding_db.execute(
        "UPDATE records SET stored=? WHERE id=1",
        (TOKEN.upper() + ".pdf",),
    )

    with pytest.raises(FilePolicyError):
        require_unique_file_binding(
            binding_db, 1, TOKEN + ".pdf"
        )

def test_unrelated_media_allowed(binding_db):
    binding_db.execute(
        "INSERT INTO s1000d_media VALUES(?,?)",
        ("media-2", "b" * 32 + ".pdf"),
    )

    assert require_unique_file_binding(
        binding_db, 1, TOKEN + ".pdf"
    ) == "manual.pdf"

def test_header_copy_isolation():
    result = policy()
    headers = result.as_headers()
    headers["Cache-Control"] = "public"

    assert "no-store" in result.as_headers()["Cache-Control"]

def test_missing_connection():
    with pytest.raises(FilePolicyError):
        require_unique_file_binding(
            None, 1, TOKEN + ".pdf"
        )
