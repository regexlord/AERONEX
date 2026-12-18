
from contextlib import ExitStack
import hmac
import secrets

from fastapi import APIRouter, Request, HTTPException, Response
from pydantic import BaseModel

from backend.database.db import db
from backend.permissions.roles import (
    is_admin,
    is_valid_role,
)
from backend.authentication.validation import validate_username
from backend.database.transactions import write_transaction
from backend.audit.logger import log_event
from backend.authentication.security_telemetry import security_telemetry
from backend.authentication.passwords import (
    digest,
    validate_login_password,
    dummy_password_verification
)


from backend.authentication.rate_limiter import (
    login_rate_limiter,
    RateLimitExceeded
)


from backend.authentication.database_errors import AuthenticationDatabaseRoute

router = APIRouter(route_class=AuthenticationDatabaseRoute)
from backend.authentication.sessions import (
    session_manager,
    SessionCapacityError,
    SessionError
)

sessions = session_manager


class Login(BaseModel):
    name: str
    password: str




def save_user(c, n, p, r):
    s = secrets.token_hex(16)

    c.execute(
        "INSERT INTO users(name,role,salt,digest) VALUES(?,?,?,?)",
        (n, r, s, digest(p, s))
    )


def auth(req, admin=False):

    token = req.cookies.get("session", "")
    session = sessions.resolve(token, touch=False)
    user_id = session.user_id if session else None

    with db() as c:

        u = c.execute(
            "SELECT user_id,name,role FROM users "
            "WHERE user_id=? AND digest!='!disabled'",
            (user_id,)
        ).fetchone()

        if not u:

            sessions.revoke(token)

            with write_transaction(c):
                log_event(
                    c,
                    module="authentication",
                    action="SESSION_INVALID",
                    result="denied",
                    details="Missing or invalid session"
                )


            raise HTTPException(401)

        if (
            not is_valid_role(u["role"])
            or (admin and not is_admin(u["role"]))
        ):

            with write_transaction(c):
                log_event(
                    c,
                    actor=u,
                    module="authentication",
                    action="ACCESS_DENIED",
                    result="denied",
                    details="Administrator privileges required"
                )


            raise HTTPException(403)

        if sessions.resolve(token) is None:
            raise HTTPException(401)

        return dict(u)




def authorize_transaction(
    connection,
    req,
    actor,
    *,
    admin=False
):
    """Revalidate an authenticated actor inside a transaction.

    Never open another connection, commit, or roll back.
    Authorization failures abort the caller's operation.
    """

    if not connection.in_transaction:
        raise RuntimeError(
            "Transaction-bound authorization requires "
            "an active transaction"
        )

    token = req.cookies.get("session", "")

    session = sessions.resolve(
        token,
        touch=False
    )

    if (
        session is None
        or session.user_id != actor.get("user_id")
    ):
        raise HTTPException(401)

    current = connection.execute(
        "SELECT user_id, name, role FROM users "
        "WHERE user_id=? AND digest!='!disabled'",
        (session.user_id,)
    ).fetchone()

    if current is None:
        raise HTTPException(401)

    if (
        not is_valid_role(current["role"])
        or current["role"] != actor.get("role")
    ):
        raise HTTPException(403)

    if admin and not is_admin(current["role"]):
        raise HTTPException(403)

    confirmed = sessions.resolve(
        token,
        touch=False
    )

    if (
        confirmed is None
        or confirmed.user_id != current["user_id"]
    ):
        raise HTTPException(401)

    return dict(current)


@router.post("/api/login")
def login(x: Login, response: Response, req: Request):

    client_ip = req.client.host if req.client else None

    username = x.name

    if len(username) > 256:
        username = ""

    try:
        username.encode("utf-8")
    except UnicodeError:
        username = ""

    try:

        with login_rate_limiter.attempt(
            username, client_ip
        ) as attempt:

            try:

                if username != x.name:
                    raise HTTPException(401)

                result = _login_verified(x, response)

            except HTTPException as error:

                if error.status_code == 401:
                    attempt.failure()

                raise

            attempt.success()

            return result

    except RateLimitExceeded as error:

        try:
            security_telemetry.record(
                error.reason,
                error.retry_after,
                db
            )
        except Exception:
            pass

        raise HTTPException(
            status_code=429,
            detail="Login temporarily restricted",
            headers={
                "Retry-After": str(error.retry_after)
            }
        ) from None


def _login_verified(x: Login, response: Response):

    validate_login_password(x.password)

    try:
        canonical_name = validate_username(x.name)
    except HTTPException:
        dummy_password_verification(x.password)
        raise HTTPException(401) from None

    with db() as c:

        u = c.execute(
            "SELECT * FROM users WHERE LOWER(name)=LOWER(?)",
            (canonical_name,)
        ).fetchone()

        if not u:

            dummy_password_verification(x.password)

            with write_transaction(c):
                log_event(
                    c,
                    module="authentication",
                    action="LOGIN_FAILED",
                    result="failed",
                    details="Invalid credentials"
                )


            raise HTTPException(401)

        if u["digest"] == "!disabled":

            dummy_password_verification(x.password)

            with write_transaction(c):
                log_event(
                    c,
                    actor=u,
                    module="authentication",
                    action="LOGIN_DENIED",
                    result="denied",
                    details="Account disabled"
                )


            raise HTTPException(401)

        if not hmac.compare_digest(
            u["digest"],
            digest(x.password, u["salt"])
        ):

            with write_transaction(c):
                log_event(
                    c,
                    actor=u,
                    module="authentication",
                    action="LOGIN_FAILED",
                    result="failed",
                    details="Invalid credentials"
                )


            raise HTTPException(401)

        token = None

        with ExitStack() as session_guard:
            try:
                with write_transaction(c):
                    session_guard.enter_context(
                        sessions.coordination()
                    )

                    current = c.execute(
                        "SELECT * FROM users WHERE user_id=?",
                        (u["user_id"],)
                    ).fetchone()

                    if (
                        not current
                        or current["digest"] == "!disabled"
                        or current["digest"] != u["digest"]
                        or current["salt"] != u["salt"]
                        or current["name"] != u["name"]
                        or current["role"] != u["role"]
                        or not is_valid_role(current["role"])
                    ):
                        raise HTTPException(401)

                    u = current

                    token = sessions.create(u["user_id"])

                    log_event(
                        c,
                        actor=u,
                        module="authentication",
                        action="LOGIN",
                        result="success"
                    )

            except SessionCapacityError:

                if token:
                    sessions.revoke(token)

                raise HTTPException(
                    429, "Session capacity reached"
                )

            except SessionError:

                if token:
                    sessions.revoke(token)

                raise HTTPException(
                    503, "Session service unavailable"
                )

            except BaseException:

                if token:
                    sessions.revoke(token)

                raise

    response.set_cookie(
        "session",
        token,
        httponly=True,
        samesite="strict"
    )

    return {
        "name": u["name"],
        "role": u["role"]
    }


@router.post("/api/logout")
def logout(req: Request, response: Response):

    token = req.cookies.get("session", "")
    session = sessions.revoke(token)

    if session:

        with db() as c:

            u = c.execute(
                "SELECT name,role FROM users WHERE user_id=?",
                (session.user_id,)
            ).fetchone()

            if u:

                with write_transaction(c):
                    log_event(
                        c,
                        actor=u,
                        module="authentication",
                        action="LOGOUT",
                        result="success"
                    )

    response.delete_cookie("session")

    return {}


@router.get("/api/me")
def me(req: Request):
    actor = auth(req)

    return {
        "name": actor["name"],
        "role": actor["role"]
    }
