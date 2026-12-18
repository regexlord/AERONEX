
from pathlib import Path

from backend.database.db import db
from backend.authentication.auth import router as auth_router
from backend.authentication.users import router as users_router
from backend.documents.routes import router as documents_router

BASE = Path(__file__).resolve().parent.parent


def test_database_connection():
    connection = db()
    try:
        assert connection.execute("SELECT 1").fetchone()[0] == 1
    finally:
        connection.close()


def test_database_tables():
    connection = db()
    try:
        tables = connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        ).fetchall()
        names = {row[0] for row in tables}
        assert "users" in names
        assert "records" in names
    finally:
        connection.close()


def test_authentication_routes():
    assert len(auth_router.routes) > 0


def test_user_routes():
    assert any(
        route.path == "/api/users"
        for route in users_router.routes
    )


def test_document_routes():
    assert any(
        route.path == "/api/records"
        for route in documents_router.routes
    )


def test_frontend_html():
    assert (BASE / "frontend/pages/index.html").is_file()


def test_frontend_css():
    assert (BASE / "frontend/css/style.css").is_file()


def test_frontend_javascript():
    assert (BASE / "frontend/js/app.js").is_file()
