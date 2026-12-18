"""Match only user-selected relative file metadata; never open a path."""
import re
from pathlib import PurePosixPath

CODE = re.compile(r"[A-Z0-9][A-Z0-9-]{0,63}\Z", re.ASCII)
EXTENSIONS = frozenset({".pdf", ".xml", ".txt", ".docx", ".xlsx", ".jpg", ".jpeg", ".png", ".webp"})

def normalize_order_code(value):
    if type(value) is not str or not CODE.fullmatch(value.upper()) or not value.isascii():
        raise ValueError("Invalid work order code")
    return value.upper()

def relative_filename(value):
    if type(value) is not str or not 1 <= len(value) <= 400:
        raise ValueError("Invalid relative filename")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value) or "\\" in value or ":" in value:
        raise ValueError("Invalid relative filename")
    parts = value.split("/")
    if any(not part or part in (".", "..") or part != part.strip() for part in parts):
        raise ValueError("Invalid relative filename")
    path = PurePosixPath(value)
    if path.is_absolute():
        raise ValueError("Invalid relative filename")
    return path

def match_key(value):
    path = relative_filename(value)
    if path.suffix.lower() not in EXTENSIONS:
        return None
    token = path.stem.split("__", 1)[0]
    try:
        return normalize_order_code(token)
    except ValueError:
        return None
