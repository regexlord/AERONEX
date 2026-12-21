"""User-confirmed downloads using the existing authenticated desktop HTTP routes."""
import re
from pathlib import Path
from PySide6.QtCore import QStandardPaths, QUrl
from PySide6.QtWidgets import QFileDialog, QMessageBox
from backend.documents.http_file_policy import MIME_TYPES, validate_filename, FilePolicyError

def approved_url(url, origin):
    base=QUrl(origin)
    if (url.scheme(),url.host(),url.port())!=(base.scheme(),base.host(),base.port()):
        return False
    if url.userInfo() or url.hasQuery() or url.hasFragment():
        return False
    return bool(re.fullmatch(r"/api/desktop-files/[1-9][0-9]*/(?:download|preview)|/api/s1000d/revisions/[A-Za-z0-9_-]{1,128}/xml",url.path(),re.ASCII))

def connect_desktop_download(view, origin, protected_roots, *, choose_file=None, notify=None):
    roots=tuple(Path(p).resolve() for p in protected_roots)
    def select(suggested):
        directory=QStandardPaths.writableLocation(QStandardPaths.StandardLocation.DownloadLocation)
        if not directory or not Path(directory).is_dir():
            directory=str(Path.home())
        path,_=QFileDialog.getSaveFileName(view,"AERONEX | Save file",str(Path(directory)/suggested))
        return path
    def message():
        QMessageBox.warning(view,"AERONEX","File could not be saved. Choose a new file outside the application data and installation folders.")
    chooser=choose_file if choose_file is not None else select
    report=notify if notify is not None else message
    def handle(request):
        if not approved_url(request.url(),origin):
            request.cancel()
            return
        try:
            suggested=request.downloadFileName()
            extension=Path(suggested).suffix.lower()
            if extension not in MIME_TYPES:
                raise FilePolicyError("Unsupported download")
            validate_filename(suggested,extension)
            chosen=chooser(suggested)
            if not chosen:
                request.cancel()
                return
            target=Path(chosen)
            validate_filename(target.name,extension)
            if not target.is_absolute() or not target.parent.is_dir() or target.exists() or target.is_symlink():
                raise FilePolicyError("Unsafe destination")
            parent=target.parent.resolve()
            if any(parent.is_relative_to(root) for root in roots):
                raise FilePolicyError("Protected destination")
            request.setDownloadDirectory(str(parent))
            request.setDownloadFileName(target.name)
            request.accept()
        except Exception:
            request.cancel()
            report()
    view.page().profile().downloadRequested.connect(handle)
    return handle
