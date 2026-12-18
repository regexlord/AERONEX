@echo off
setlocal
cd /d "%~dp0"

set "PYTHON=%~dp0.venv_next\Scripts\python.exe"

if not exist "%PYTHON%" goto fail

"%PYTHON%" -c "from backend.runtime_guard import require_application_runtime; require_application_runtime()"

if errorlevel 1 goto fail

"%PYTHON%" "%~dp0desktop.py"

if errorlevel 1 goto fail

exit /b 0

:fail
echo.
echo AERONEX startup failed.
echo Use the approved runtime or verified offline recovery.
pause
exit /b 1
