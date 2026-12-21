"""Strict effective route binding for the verified FastAPI runtime."""

import fastapi
import starlette

from fastapi import HTTPException
from fastapi.routing import APIRoute, _IncludedRouter
from starlette.routing import compile_path

EFFECTIVE_ROUTE_BINDING_VERSION = "1.0.1"


def deny_route():
    raise HTTPException(403, "Access denied")


def iter_effective_routes(app):
    for route in app.routes:
        if isinstance(route, APIRoute):
            yield route, route.path, route.methods

        elif isinstance(route, _IncludedRouter):
            for context in route.effective_route_contexts():
                original = context.original_route

                if isinstance(original, APIRoute):
                    yield original, context.path, context.methods


def require_effective_route_binding(request, route_template):
    try:
        if (
            fastapi.__version__ != "0.165.0"
            or starlette.__version__ != "1.10.0"
        ):
            deny_route()

        scope = request.scope
        route = scope.get("route")
        app = scope.get("app")
        method = request.method
        path = scope.get("path")

        if not isinstance(route, APIRoute):
            deny_route()

        if app is None:
            deny_route()

        if scope.get("endpoint") is not route.endpoint:
            deny_route()

        if type(route_template) is not str:
            deny_route()

        if type(path) is not str:
            deny_route()

        if scope.get("root_path", "") != "":
            deny_route()

        if method not in route.methods:
            deny_route()

        candidates = [
            original
            for original, effective_path, methods
            in iter_effective_routes(app)
            if effective_path == route_template
            and method in methods
        ]

        if len(candidates) != 1:
            deny_route()

        if candidates[0] is not route:
            deny_route()

        regex, _, convertors = compile_path(route_template)
        match = regex.fullmatch(path)

        if match is None:
            deny_route()

        expected_params = {
            name: convertors[name].convert(value)
            for name, value in match.groupdict().items()
        }

        actual_params = scope.get("path_params")

        if type(actual_params) is not dict:
            deny_route()

        if actual_params != expected_params:
            deny_route()

        return True

    except HTTPException:
        raise

    except Exception:
        deny_route()
