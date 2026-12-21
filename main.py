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
def bg(slot:str):
 if slot not in ('login','main','sub','detail'): raise HTTPException(404)
 for ext in ('.jpg','.png','.webp'):
  path=BASE/'assets'/(slot+ext)
  if path.is_file(): return FileResponse(path)
 with db() as c: r=c.execute('SELECT stored FROM backgrounds WHERE slot=?',(slot,)).fetchone()
 if r and (FILES/r['stored']).is_file(): return FileResponse(FILES/r['stored'])
 raise HTTPException(404)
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
