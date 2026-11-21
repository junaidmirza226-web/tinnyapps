@echo off
title NetGuardian Floating Pill
cd /d "%~dp0"
if exist "dist\NetGuardian.exe" (
    start "" "dist\NetGuardian.exe" --pill
    exit
) else (
    python widget/floating_pill.py
)
