"""First-start desktop provisioning prompt; no automatic account recovery."""
import os
from contextlib import closing
from pathlib import Path
from fastapi import HTTPException
from backend.authentication.passwords import validate_new_password
from backend.database.provider import sqlite3

class ProvisioningCancelled(RuntimeError):
    pass

def first_run_needed(database):
    db=Path(database)
    if not db.exists():
        return True
    with closing(sqlite3.connect(db.resolve().as_uri()+'?mode=ro',uri=True)) as c:
        tables={r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if 'settings' in tables and c.execute("SELECT 1 FROM settings WHERE key='provisioned'").fetchone():
            return False
        if 'users' in tables and c.execute("SELECT COUNT(*) FROM users").fetchone()[0]:
            return False
    return True

def prepare_desktop_password(database, *, ask=None, warn=None):
    # Explicit environment credentials remain supported for controlled setup/tests.
    if os.getenv('AERONEX_ADMIN_PASSWORD') or not first_run_needed(database):
        return False
    if ask is None:
        from PySide6.QtWidgets import QInputDialog,QLineEdit
        def ask(message):
            return QInputDialog.getText(None,'AERONEX | First installation',message,QLineEdit.EchoMode.Password)
    if warn is None:
        from PySide6.QtWidgets import QMessageBox
        def warn(message):
            QMessageBox.warning(None,'AERONEX',message)
    while True:
        first,ok=ask('Set the initial admin001 password (15–128 characters). / Ilk yonetici parolasi (15–128 karakter).')
        if not ok:raise ProvisioningCancelled()
        try:validate_new_password(first)
        except HTTPException:
            warn('Password must contain 15–128 characters. / Parola 15–128 karakter olmali.')
            continue
        second,ok=ask('Confirm the admin001 password. / Parolayi tekrar girin.')
        if not ok:raise ProvisioningCancelled()
        if first!=second:
            warn('Passwords differ. / Parolalar ayni degil.')
            continue
        os.environ['AERONEX_ADMIN_PASSWORD']=first
        return True
