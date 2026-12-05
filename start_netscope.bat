@echo off
setlocal
title NetScope - See Your Internet
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
    echo [1/3] Creating Python virtual environment...
    where python >nul 2>&1
    if errorlevel 1 (
        echo [ERROR] Python 3.10+ not found on PATH. Install Python from https://python.org first.
        pause
        exit /b 1
    )
    python -m venv .venv
    if errorlevel 1 (
        echo [ERROR] Failed to create .venv.
        pause
        exit /b 1
    )
)

if not exist ".venv\.deps_ok" (
    echo [1/3] Installing Python dependencies...
    ".venv\Scripts\python.exe" -m pip install -r requirements.txt
    if errorlevel 1 (
        echo [ERROR] Failed to install Python dependencies.
        pause
        exit /b 1
    )
    type nul > ".venv\.deps_ok"
)

set NEED_ASSETS=0
if not exist "data\geoip\dbip-city-lite.mmdb" set NEED_ASSETS=1
if not exist "data\geoip\dbip-asn-lite.mmdb" set NEED_ASSETS=1
if not exist "data\trackers\disconnect_services.json" set NEED_ASSETS=1
if not exist "data\cables\cables.geojson" set NEED_ASSETS=1
if not exist "data\cables\landing_points.geojson" set NEED_ASSETS=1
if "%NEED_ASSETS%"=="1" (
    echo [2/3] Downloading offline GeoIP, Tracker, and Submarine Cable datasets...
    ".venv\Scripts\python.exe" scripts\fetch_assets.py
)

if not exist "frontend\dist\index.html" (
    echo [3/3] Building frontend UI...
    where npm >nul 2>&1
    if errorlevel 1 (
        echo [ERROR] Node.js / npm not found on PATH. Install Node.js 18+ from https://nodejs.org first.
        pause
        exit /b 1
    )
    if exist "frontend\package-lock.json" (
        call npm --prefix frontend ci
        if errorlevel 1 call npm --prefix frontend install
    ) else (
        call npm --prefix frontend install
    )
    if errorlevel 1 (
        echo [ERROR] Frontend npm install failed.
        pause
        exit /b 1
    )
    call npm --prefix frontend run build
    if errorlevel 1 (
        echo [ERROR] Frontend build failed.
        pause
        exit /b 1
    )
)

".venv\Scripts\python.exe" scripts\run_netscope.py %*
