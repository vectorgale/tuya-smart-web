@echo off
setlocal
title Tuya Smart Home Web App
cd /d "%~dp0"

set "PORT=8787"
if not "%~1"=="" set "PORT=%~1"

echo ============================================================
echo   Tuya Smart Home Web Dashboard
echo   Starting local server on http://localhost:%PORT%
echo ============================================================
echo.

where node >nul 2>nul
if %errorlevel%==0 (
    echo [Launcher] Detected Node.js - launching server.js...
    start "" http://localhost:%PORT%
    node server.js --port %PORT%
    goto :end
)

echo [Launcher] Launching zero-install Windows PowerShell server...
start "" http://localhost:%PORT%
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0server.ps1" -Port %PORT%

:end
if errorlevel 1 (
    echo.
    echo Server exited with an error. Press any key to close.
    pause >nul
)
endlocal
