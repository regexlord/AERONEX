
# AERONEX Launcher Diagnostics
import sys
import os
from pathlib import Path

if sys.stdout is None or sys.stderr is None:
    log_dir = (
        Path(os.environ["LOCALAPPDATA"])
        / "AERONEX"
        / "logs"
    )

    log_dir.mkdir(parents=True, exist_ok=True)

    startup_log = open(
        log_dir / "desktop-startup.log",
        "a",
        encoding="utf-8",
        buffering=1
    )

    if sys.stdout is None:
        sys.stdout = startup_log

    if sys.stderr is None:
        sys.stderr = startup_log

    print("AERONEX startup initiated", flush=True)


from pathlib import Path
from backend.runtime_guard import require_application_runtime
require_application_runtime()

from PySide6.QtGui import QIcon
import threading
import socket
import time
import urllib.request

import uvicorn

from backend.authentication.http_boundary import HttpBoundary
from PySide6.QtWidgets import QApplication
from PySide6.QtWebEngineWidgets import QWebEngineView
from PySide6.QtWebEngineCore import QWebEngineSettings
from PySide6.QtCore import QUrl

a = QApplication([])
a.setApplicationName("AERONEX")
a.setApplicationVersion("0.1.2")
from backend.config import DATA
from backend.authentication.desktop_first_run import prepare_desktop_password, ProvisioningCancelled
try:
    prepare_desktop_password(DATA / "data.db")
    from main import app
except ProvisioningCancelled:
    sys.exit(0)
finally:
    os.environ.pop("AERONEX_ADMIN_PASSWORD", None)

s = socket.socket()
s.bind(("127.0.0.1", 0))
port = s.getsockname()[1]
s.close()

trusted_origin = f"http://127.0.0.1:{port}"
protected_app = HttpBoundary(
    app,
    trusted_origin=trusted_origin,
)

server = uvicorn.Server(
    uvicorn.Config(
        protected_app,
        host="127.0.0.1",
        port=port,
        log_level="warning",
        proxy_headers=False
    )
)

threading.Thread(
    target=server.run,
    daemon=True
).start()

for i in range(100):
    try:
        urllib.request.urlopen(
            f"http://127.0.0.1:{port}/",
            timeout=0.2
        )
        break
    except Exception:
        time.sleep(0.1)

import ctypes
import sys

if sys.platform == "win32":
    ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(
        "AERONEX.AviationManagement.Desktop"
    )

icon_path = Path(__file__).resolve().parent / "AERONEX.KIZILELMA.TOP.ico"

if icon_path.is_file():
    a.setWindowIcon(QIcon(str(icon_path)))

w = QWebEngineView()

if icon_path.is_file():
    w.setWindowIcon(QIcon(str(icon_path)))

settings = w.settings()

settings.setAttribute(
    QWebEngineSettings.WebAttribute.PluginsEnabled,
    True
)

settings.setAttribute(
    QWebEngineSettings.WebAttribute.PdfViewerEnabled,
    True
)

w.setWindowTitle("AERONEX | 0.1.2")
w.resize(1400, 900)

from backend.config import DATA, BASE
from backend.documents.desktop_download import connect_desktop_download
desktop_download_handler = connect_desktop_download(w, trusted_origin, (DATA, BASE))

w.load(QUrl(f"http://127.0.0.1:{port}/"))
w.show()

a.exec()
server.should_exit = True
