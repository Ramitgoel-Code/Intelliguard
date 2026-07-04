@echo off
title IntelliGuard Setup
color 0B

echo.
echo  ================================================
echo   IntelliGuard - AI Powered IDS - Setup
echo  ================================================
echo.

:: Check Python
python --version >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Python not found! Please install Python 3.9+ from https://python.org
    pause
    exit /b 1
)

echo [+] Python found.

:: Create virtual environment
if not exist "venv" (
    echo [*] Creating virtual environment...
    python -m venv venv
)

:: Activate venv
call venv\Scripts\activate.bat

:: Upgrade pip
echo [*] Upgrading pip...
python -m pip install --upgrade pip --quiet

:: Install requirements
echo [*] Installing dependencies (this may take a minute)...
pip install -r requirements.txt --quiet

if errorlevel 1 (
    echo [ERROR] Failed to install dependencies.
    pause
    exit /b 1
)

echo [+] All dependencies installed!
echo.
echo  ================================================
echo   Starting IntelliGuard...
echo   Open browser at: http://127.0.0.1:5000
echo  ================================================
echo.

python app.py

pause
