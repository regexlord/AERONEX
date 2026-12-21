import pytest

from fastapi import APIRouter, FastAPI, Request
from fastapi.testclient import TestClient

from backend.permissions.effective_route_binding import (
    require_effective_route_binding,
)

LAYOUTS = (
    "flat",
    "nested",
    "include_prefix",
    "explicit_path",
)

SCENARIOS = (
    ("GET", "/api/me"),
    ("POST", "/api/users"),
    ("GET", "/api/secure-files/7/download"),
)


def build_app(layout, fault=None):
    app = FastAPI(
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    router = APIRouter(
        prefix="/api" if layout == "flat" else ""
    )

    prefix = "/api" if layout == "explicit_path" else ""

    def check(request, template):
        if fault == "wrong_template":
            template = "/api/users"
        elif fault == "missing_route":
            request.scope.pop("route", None)
        elif fault == "wrong_endpoint":
            request.scope["endpoint"] = object()
        elif fault == "wrong_path":
            request.scope["path"] = "/unregistered"
        elif fault == "wrong_params":
            request.scope["path_params"] = {
                "record_id": "999"
            }
        elif fault == "missing_params":
            request.scope.pop("path_params", None)
        elif fault == "wrong_method":
            request.scope["method"] = "PATCH"
        elif fault == "missing_app":
            request.scope.pop("app", None)
        elif fault == "root_path":
            request.scope["root_path"] = "/proxy"

        require_effective_route_binding(request, template)

        return {"authorized": True}

    @router.get(prefix + "/me")
    def me(request: Request):
        return check(request, "/api/me")

    @router.post(prefix + "/users")
    def users(request: Request):
        return check(request, "/api/users")

    @router.get(prefix + "/secure-files/{record_id}/download")
    def download(record_id: int, request: Request):
        return check(
            request,
            "/api/secure-files/{record_id}/download",
        )

    if layout == "nested":
        outer = APIRouter(prefix="/api")
        outer.include_router(router)
        app.include_router(outer)
    elif layout == "include_prefix":
        app.include_router(router, prefix="/api")
    else:
        app.include_router(router)

    return app


@pytest.mark.parametrize("layout", LAYOUTS)
@pytest.mark.parametrize("method,path", SCENARIOS)
def test_effective_binding(layout, method, path):
    with TestClient(build_app(layout)) as client:
        response = client.request(method, path)

    assert response.status_code == 200
    assert response.json() == {"authorized": True}


@pytest.mark.parametrize("layout", LAYOUTS)
@pytest.mark.parametrize("fault", (
    "wrong_template",
    "missing_route",
    "wrong_endpoint",
    "wrong_path",
    "wrong_params",
    "missing_params",
    "wrong_method",
    "missing_app",
    "root_path",
))
def test_invalid_binding(layout, fault):
    with TestClient(build_app(layout, fault)) as client:
        response = client.get("/api/me")

    assert response.status_code == 403
    assert response.json() == {"detail": "Access denied"}


@pytest.mark.parametrize("layout", LAYOUTS)
@pytest.mark.parametrize("record_id", (1, 7, 999))
def test_resource_parameters(layout, record_id):
    with TestClient(build_app(layout)) as client:
        response = client.get(
            f"/api/secure-files/{record_id}/download"
        )

    assert response.status_code == 200


@pytest.mark.parametrize("layout", LAYOUTS)
def test_resource_parameter_mismatch(layout):
    with TestClient(
        build_app(layout, "wrong_params")
    ) as client:
        response = client.get(
            "/api/secure-files/7/download"
        )

    assert response.status_code == 403


@pytest.mark.parametrize("layout", LAYOUTS)
def test_unknown_route(layout):
    with TestClient(build_app(layout)) as client:
        assert client.get("/api/unknown").status_code == 404


@pytest.mark.parametrize("layout", LAYOUTS)
def test_method_isolation(layout):
    with TestClient(build_app(layout)) as client:
        assert client.post("/api/me").status_code == 405


@pytest.mark.parametrize("layout", LAYOUTS)
def test_duplicate_registration(layout):
    app = build_app(layout)

    @app.get("/api/me")
    def duplicate():
        return {"duplicate": True}

    with TestClient(app) as client:
        response = client.get("/api/me")

    assert response.status_code == 403


@pytest.mark.parametrize("prefix", (
    "/other",
    "/admin",
    "/api-extra",
    "/api/api",
))
def test_wrong_prefix(prefix):
    app = FastAPI()
    router = APIRouter()

    @router.get("/me")
    def me(request: Request):
        require_effective_route_binding(
            request, "/api/me"
        )
        return {"authorized": True}

    app.include_router(router, prefix=prefix)

    with TestClient(app) as client:
        response = client.get(prefix + "/me")

    assert response.status_code == 403


def test_shared_endpoint_alias():
    app = FastAPI()
    router = APIRouter()

    @router.get("/me")
    def me(request: Request):
        require_effective_route_binding(
            request, "/api/me"
        )
        return {"authorized": True}

    app.include_router(router, prefix="/api")
    app.include_router(router, prefix="/alias")

    with TestClient(app) as client:
        assert client.get("/api/me").status_code == 200
        assert client.get("/alias/me").status_code == 403
