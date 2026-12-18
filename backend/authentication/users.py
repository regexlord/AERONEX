
from backend.database.provider import sqlite3
from backend.permissions.roles import is_valid_role, is_admin
import secrets

from typing import Optional
from fastapi import APIRouter, Request, HTTPException
from pydantic import BaseModel

from backend.database.db import db
from backend.database.transactions import write_transaction
from backend.database.transactions import read_transaction
from backend.audit.logger import log_event
from backend.authentication.auth import (
    auth, digest, save_user, Login, sessions,
    authorize_transaction
)
from backend.authentication.passwords import (
    prepare_new_credentials
)
from backend.authentication.validation import (
    validate_username,
    username_exists,
    validate_full_name,
    validate_department
)

from backend.authentication.database_errors import AuthenticationDatabaseRoute

router = APIRouter(route_class=AuthenticationDatabaseRoute)



from contextlib import contextmanager, ExitStack


@contextmanager
def coordinated_account_transaction(connection):
    """Coordinate database commit and session revocation.

    Lock order: database transaction, then session lock.
    Rollback preserves existing sessions.
    """

    pending = set()

    def revoke_after_commit(user_id):

        if not isinstance(user_id, str) or not user_id:
            raise ValueError("Invalid revocation identity")

        pending.add(user_id)

    with ExitStack() as session_guard:

        with write_transaction(connection) as active:

            session_guard.enter_context(
                sessions.coordination()
            )

            yield active, revoke_after_commit

        for user_id in sorted(pending):

            revoke_sessions(user_id)


def user_snapshot(c, name):
    row = c.execute(
        "SELECT user_id, name, role, full_name, department, "
        "digest != '!disabled' AS active "
        "FROM users WHERE name=?",
        (name,)
    ).fetchone()

    return dict(row) if row else None


def audit_user(c, actor, action, name, before=None):
    after = user_snapshot(c, name)
    identity = after or before

    log_event(
        c,
        actor=actor,
        module="users",
        action=action,
        target_type="user",
        target_id=identity["user_id"],
        old_value=before,
        new_value=after
    )




class User(Login):
    role: str
    full_name: str = ""
    department: str = ""


class UserEdit(BaseModel):
    old_name: str
    new_name: str
    full_name: Optional[str] = None
    department: Optional[str] = None


@router.get("/api/users")
def users(req: Request):
    actor = auth(req, True)

    with db() as connection:
        # Acquire session coordination before the read snapshot.
        # Do not start a write transaction under this guard.
        with sessions.coordination():
            with read_transaction(connection) as c:
                actor = authorize_transaction(
                    c, req, actor, admin=True
                )
                return [
                    dict(r) for r in c.execute(
                        "SELECT name, role, full_name, department, "
                        "digest != '!disabled' AS active "
                        "FROM users ORDER BY role, name"
                    )
                ]


@router.post("/api/users")
def adduser(x: User, req: Request):
    actor = auth(req, True)

    name = validate_username(x.name)
    full_name = validate_full_name(x.full_name)
    department = validate_department(x.department)

    if not is_valid_role(x.role):
        raise HTTPException(400, "Invalid role")

    salt, new_digest = prepare_new_credentials(
        x.password
    )

    try:
        with db() as connection:
            with write_transaction(connection) as c:
                actor = authorize_transaction(
                    c, req, actor, admin=True
                )

                if username_exists(c, name):
                    raise HTTPException(409, "Username already exists")

                c.execute(
                    "INSERT INTO users"
                    "(name, role, salt, digest, full_name, department) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (
                        name,
                        x.role,
                        salt,
                        new_digest,
                        full_name,
                        department
                    )
                )

                audit_user(c, actor, "USER_CREATED", name)

    except sqlite3.IntegrityError:
        raise HTTPException(409, "Username already exists")

    return {}


@router.post("/api/users/activate")
def activate(x: User, req: Request):
    actor = auth(req, True)
    name = validate_username(x.name)

    if not is_valid_role(x.role):
        raise HTTPException(400)

    salt, new_digest = prepare_new_credentials(
        x.password
    )

    with db() as connection:
        with write_transaction(connection) as c:
            actor = authorize_transaction(
                c, req, actor, admin=True
            )

            before = user_snapshot(c, name)

            result = c.execute(
                "UPDATE users SET salt=?, digest=? "
                "WHERE name=? AND role=? AND digest='!disabled'",
                (salt, new_digest, name, x.role)
            )

            if not result.rowcount:
                raise HTTPException(409)

            audit_user(c, actor, "USER_ACTIVATED", name, before)

    return {}


@router.post("/api/users/edit")
def edit_user(x: UserEdit, req: Request):
    actor = auth(req, True)

    old_name = validate_username(x.old_name)
    new_name = validate_username(x.new_name)

    validated_full_name = (
        None if x.full_name is None
        else validate_full_name(x.full_name)
    )

    validated_department = (
        None if x.department is None
        else validate_department(x.department)
    )

    try:
        with db() as connection:
            with coordinated_account_transaction(connection) as (c, revoke_after_commit):
                actor = authorize_transaction(
                    c, req, actor, admin=True
                )

                before = user_snapshot(c, old_name)

                user = c.execute(
                    "SELECT name, full_name, department "
                    "FROM users WHERE name=?",
                    (old_name,)
                ).fetchone()

                if not user:
                    raise HTTPException(404, "User not found")

                duplicate = c.execute(
                    "SELECT 1 FROM users "
                    "WHERE LOWER(name)=? AND name<>?",
                    (new_name, old_name)
                ).fetchone()

                if duplicate:
                    raise HTTPException(409, "Username already exists")

                full_name = (
                    user["full_name"] if x.full_name is None
                    else validated_full_name
                )

                department = (
                    user["department"] if x.department is None
                    else validated_department
                )

                audit_user_actor = dict(actor)
                if actor["user_id"] == before["user_id"]:
                    audit_user_actor["name"] = new_name

                c.execute(
                    "UPDATE users SET name=?, full_name=?, "
                    "department=? WHERE name=?",
                    (new_name, full_name, department, old_name)
                )

                audit_user(c, audit_user_actor, "USER_UPDATED", new_name, before)

                if new_name != old_name:
                    revoke_after_commit(before["user_id"])
    except sqlite3.IntegrityError:
        raise HTTPException(409, "Username already exists")


    return {
        "success": True,
        "name": new_name
    }


# ACCOUNT MANAGEMENT V2

class AccountAction(BaseModel):
    name: str


class PasswordReset(BaseModel):
    name: str
    password: str


def revoke_sessions(user_id):
    return sessions.revoke_user(user_id)


@router.post("/api/users/deactivate")
def deactivate_user(x: AccountAction, req: Request):
    actor = auth(req, True)
    name = validate_username(x.name)

    with db() as connection:
        with coordinated_account_transaction(connection) as (c, revoke_after_commit):
            actor = authorize_transaction(
                c, req, actor, admin=True
            )

            target = c.execute(
                "SELECT user_id, name, role, digest FROM users WHERE name=?",
                (name,)
            ).fetchone()

            if not target:
                raise HTTPException(404, "User not found")

            if target["digest"] == "!disabled":
                raise HTTPException(409, "Account already inactive")

            if actor["user_id"] == target["user_id"]:
                raise HTTPException(400, "Cannot deactivate own account")

            if is_admin(target["role"]):
                count = c.execute(
                    "SELECT COUNT(*) FROM users "
                    "WHERE role='01' AND digest!='!disabled'"
                ).fetchone()[0]

                if count <= 1:
                    raise HTTPException(
                        400, "Cannot deactivate last administrator"
                    )

            before = user_snapshot(c, name)

            c.execute(
                "UPDATE users SET digest=? WHERE name=?",
                ("!disabled", name)
            )

            audit_user(c, actor, "USER_DEACTIVATED", name, before)

            revoke_after_commit(before["user_id"])

    return {"success": True}


@router.post("/api/users/reset-password")
def reset_password(x: PasswordReset, req: Request):
    actor = auth(req, True)
    name = validate_username(x.name)

    salt, new_digest = prepare_new_credentials(
        x.password
    )

    with db() as connection:
        with coordinated_account_transaction(connection) as (c, revoke_after_commit):
            actor = authorize_transaction(
                c, req, actor, admin=True
            )

            target = c.execute(
                "SELECT user_id, digest FROM users WHERE name=?",
                (name,)
            ).fetchone()

            if not target:
                raise HTTPException(404, "User not found")

            if target["digest"] == "!disabled":
                raise HTTPException(409, "Activate account first")

            c.execute(
                "UPDATE users SET salt=?, digest=? WHERE name=?",
                (salt, new_digest, name)
            )

            log_event(
                c,
                actor=actor,
                module="users",
                action="PASSWORD_RESET",
                target_type="user",
                target_id=user_snapshot(c, name)["user_id"],
                details="Password reset by administrator"
            )

            revoke_after_commit(target["user_id"])

    return {"success": True}
