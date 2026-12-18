
"""Database contention handling for authentication endpoints."""

from fastapi import HTTPException
from fastapi.routing import APIRoute

from backend.database.provider import sqlite3
from backend.database.errors import classify_database_error


RETRY_AFTER_SECONDS = 1

PUBLIC_CONTENTION_MESSAGE = (
    "Service temporarily unavailable"
)


class AuthenticationDatabaseRoute(APIRoute):

    def get_route_handler(self):

        original_handler = super().get_route_handler()

        async def handler(request):

            try:

                return await original_handler(request)

            except sqlite3.Error as error:

                information = classify_database_error(error)

                if not information.is_contention:
                    raise

                raise HTTPException(
                    status_code=503,
                    detail=PUBLIC_CONTENTION_MESSAGE,
                    headers={
                        "Retry-After": str(
                            RETRY_AFTER_SECONDS
                        ),
                        "Cache-Control": "no-store"
                    }
                ) from error

        return handler
