@echo off
title NetScope — See Your Internet
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
    echo [ERROR] Python virtual environment not found. Please run setup first.
    pause
    exit /b 1
)
".venv\Scripts\python.exe" scripts\run_netscope.py %*
