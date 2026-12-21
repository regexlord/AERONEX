from backend.runtime_guard import require_application_runtime
require_application_runtime()

from backend.database.provider import sqlite3
import os, hashlib, hmac, secrets, re, shutil, mimetypes
from pathlib import Path
from fastapi import FastAPI, Request, HTTPException, UploadFile, File, Form
from fastapi.responses import FileResponse, HTMLResponse
from pydantic import BaseModel
from backend.config import BASE, DATA, FILES
from backend.authentication.auth import (
    router as auth_router,
    auth,
    digest,
    save_user
)

from backend.authentication.request_protection import LoginRequestProtection

app = FastAPI()
app.add_middleware(LoginRequestProtection)
app.include_router(auth_router)
from backend.database.db import db
from backend.database.migrations import migrate
from backend.authentication.provisioning import provision_installation
with db() as c:
 c.executescript('CREATE TABLE IF NOT EXISTS users(name TEXT PRIMARY KEY,role TEXT,salt TEXT,digest TEXT); CREATE TABLE IF NOT EXISTS records(id INTEGER PRIMARY KEY,code TEXT,title TEXT,kind TEXT,platform TEXT,part TEXT,restricted INTEGER,filename TEXT,stored TEXT); CREATE TABLE IF NOT EXISTS backgrounds(slot TEXT PRIMARY KEY,stored TEXT);')
 c.execute('CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY,value TEXT)')
 c.execute("""CREATE TABLE IF NOT EXISTS user_backgrounds(
     user_id TEXT NOT NULL,
     slot TEXT NOT NULL CHECK(slot IN ('login','main','sub','detail')),
     stored TEXT NOT NULL,
     PRIMARY KEY(user_id, slot)
 )""")
 c.commit()
 migrate(c, target_version=5, unified=True)
 provision_installation(
     c,
     os.getenv("AERONEX_ADMIN_PASSWORD")
 )

class Login(BaseModel): name:str; password:str
class User(Login): role:str
class Record(BaseModel): code:str; title:str; kind:str='topic'; platform:str=''; part:str=''; restricted:int=0
@app.get('/api/background/{slot}')
def bg(slot: str, request: Request):
    if slot not in ('login', 'main', 'sub', 'detail'):
        raise HTTPException(404)
    actor = None
    if request.cookies.get("session"):
        try:
            actor = auth(request)
        except HTTPException:
            actor = None
    if actor:
        with db() as c:
            row = c.execute(
                "SELECT stored FROM user_backgrounds WHERE user_id=? AND slot=?",
                (actor["user_id"], slot)
            ).fetchone()
        if row:
            path = (FILES / row["stored"]).resolve()
            if path.is_file() and path.parent == (FILES / "backgrounds").resolve():
                return FileResponse(path, headers={"Cache-Control": "private, no-store"})
    for ext in ('.jpg', '.png', '.webp'):
        path = BASE / 'assets' / (slot + ext)
        if path.is_file():
            return FileResponse(path)
    with db() as c:
        row = c.execute(
            'SELECT stored FROM backgrounds WHERE slot=?', (slot,)
        ).fetchone()
    if row:
        path = (FILES / row['stored']).resolve()
        if path.is_file():
            return FileResponse(path)
    raise HTTPException(404)


@app.post('/api/background/{slot}')
async def upload_background(slot: str, request: Request,
                            file: UploadFile = File(...)):
    if slot not in ('login', 'main', 'sub', 'detail'):
        raise HTTPException(404)
    actor = auth(request)
    data = await file.read(5 * 1024 * 1024 + 1)
    if not data or len(data) > 5 * 1024 * 1024:
        raise HTTPException(413, "Image must be 1 byte to 5 MB")
    if data.startswith(b"\\xff\\xd8\\xff"):
        ext = ".jpg"
    elif data.startswith(b"\\x89PNG\\r\\n\\x1a\\n"):
        ext = ".png"
    elif len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        ext = ".webp"
    else:
        raise HTTPException(415, "Only valid JPG, PNG or WebP images are allowed")
    folder = FILES / "backgrounds"
    folder.mkdir(parents=True, exist_ok=True)
    stored = "backgrounds/" + secrets.token_hex(24) + ext
    target = folder / Path(stored).name
    target.write_bytes(data)
    old = None
    try:
        with db() as c:
            previous = c.execute(
                "SELECT stored FROM user_backgrounds WHERE user_id=? AND slot=?",
                (actor["user_id"], slot)
            ).fetchone()
            old = previous["stored"] if previous else None
            c.execute(
                """INSERT INTO user_backgrounds(user_id,slot,stored)
                   VALUES(?,?,?)
                   ON CONFLICT(user_id,slot) DO UPDATE SET stored=excluded.stored""",
                (actor["user_id"], slot, stored)
            )
            c.commit()
    except Exception:
        target.unlink(missing_ok=True)
        raise
    if old:
        old_path = (FILES / old).resolve()
        if old_path.parent == folder.resolve():
            old_path.unlink(missing_ok=True)
    return {"ok": True, "slot": slot}


@app.delete('/api/background/{slot}')
def reset_background(slot: str, request: Request):
    if slot not in ('login', 'main', 'sub', 'detail'):
        raise HTTPException(404)
    actor = auth(request)
    with db() as c:
        row = c.execute(
            "SELECT stored FROM user_backgrounds WHERE user_id=? AND slot=?",
            (actor["user_id"], slot)
        ).fetchone()
        c.execute(
            "DELETE FROM user_backgrounds WHERE user_id=? AND slot=?",
            (actor["user_id"], slot)
        )
        c.commit()
    if row:
        path = (FILES / row["stored"]).resolve()
        if path.parent == (FILES / "backgrounds").resolve():
            path.unlink(missing_ok=True)
    return {"ok": True, "slot": slot, "reset": True}
@app.get('/')
def index(): return HTMLResponse((BASE/'frontend/pages/index.html').read_text(encoding='utf8'))


from fastapi.staticfiles import StaticFiles

app.mount(
    "/frontend/css",
    StaticFiles(directory=BASE / "frontend/css"),
    name="frontend_css"
)

app.mount(
    "/frontend/js",
    StaticFiles(directory=BASE / "frontend/js"),
    name="frontend_js"
)


from backend.authentication.users import router as users_router

app.include_router(users_router)


from backend.documents.routes import router as documents_router

app.include_router(documents_router)

# AERONEX secure document delivery foundation
from backend.documents.policy_secure_file_http import (
    create_policy_secure_file_router,
    create_desktop_file_router,
)
app.include_router(
    create_policy_secure_file_router(
        db,
        FILES,
        cookie_name='session',
    )
)



# AERONEX desktop secure document delivery
app.include_router(
    create_desktop_file_router(
        db,
        FILES,
        cookie_name='session',
    )
)

# AERONEX Permission Management
from backend.permissions.routes import router as permissions_router
app.include_router(permissions_router)

# AERONEX enterprise management routes
from backend.permissions.management_routes import (
    router as management_router,
)
from backend.permissions.advanced_permission_routes import (
    router as advanced_permission_router,
)

app.include_router(management_router)
app.include_router(advanced_permission_router)


from backend.audit.routes import router as audit_router

app.include_router(audit_router)


# AERONEX S1000D administrative read foundation
from backend.s1000d.routes import router as s1000d_router

app.include_router(s1000d_router)


# AERONEX operations administrative foundation
from backend.operations.api import router as operations_router

app.include_router(operations_router)
