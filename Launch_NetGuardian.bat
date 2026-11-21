@echo off
title NetGuardian Command Center
cd /d "%~dp0"
if exist "dist\NetGuardian.exe" (
    start "" "dist\NetGuardian.exe"
    exit
) else (
    python app.py
)
if %ERRORLEVEL% NEQ 0 (
    echo.
    echo [Error] Failed to start NetGuardian. Press any key to exit.
    pause >nul
)
