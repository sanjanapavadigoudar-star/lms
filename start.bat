
@echo off
title Digital Learning Platform

cd /d "%~dp0"

set "TEACHER_INVITE_CODE=TEACHER2026"

echo Starting Digital Learning Platform...
echo.

uv run --no-project --python "%APPDATA%\uv\python\cpython-3.14.7-windows-x86_64-none\python.exe" --with flask --with bcrypt app.py

pause
