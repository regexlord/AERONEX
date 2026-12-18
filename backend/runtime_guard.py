"""Early runtime compatibility protection for AERONEX."""

import sys


SUPPORTED_PYTHON = (3, 13)


class RuntimeStartupError(RuntimeError):
    """The application runtime is incompatible."""


def require_application_runtime():
    """Validate the runtime before application initialization."""

    if sys.version_info[:2] != SUPPORTED_PYTHON:

        raise RuntimeStartupError(
            "AERONEX requires Python 3.13. "
            "Use the approved AERONEX runtime."
        )

    try:

        from backend.database.provider import (
            get_provider_information
        )

        from backend.database.runtime_safety import (
            require_wal_runtime
        )

        require_wal_runtime()

        return get_provider_information()

    except Exception as error:

        raise RuntimeStartupError(
            "AERONEX SQLite runtime validation failed."
        ) from error
