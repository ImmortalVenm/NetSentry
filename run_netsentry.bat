@echo off
REM NetSentry launcher: creates a private Python environment on first run,
REM then starts NetSentry as Administrator (needed for packet capture, ARP scan and firewall).
REM   run_netsentry.bat           -> dashboard in this window
REM   run_netsentry.bat --tray    -> background mode with a tray icon
REM   run_netsentry.bat --unlock  -> emergency: turn firewall Lockdown off
setlocal
cd /d "%~dp0"

REM --- elevate if needed ---
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting Administrator rights...
    if "%~1"=="" (
        powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    ) else (
        powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -ArgumentList '%*' -Verb RunAs"
    )
    exit /b
)

where python >nul 2>&1
if %errorlevel% neq 0 (
    echo Python 3.10+ is required. Install it from https://www.python.org/downloads/ ^(tick "Add to PATH"^).
    pause
    exit /b 1
)

if not exist ".venv\Scripts\python.exe" (
    echo First run: creating virtual environment and installing dependencies...
    python -m venv .venv || (pause & exit /b 1)
    ".venv\Scripts\python.exe" -m pip install --upgrade pip
    ".venv\Scripts\python.exe" -m pip install -r requirements.txt || (pause & exit /b 1)
    echo Downloading free GeoIP, MAC-vendor and threat-intelligence data...
    ".venv\Scripts\python.exe" -m netsentry --update-geoip --update-oui
    ".venv\Scripts\python.exe" -m netsentry --update-feeds
)

if /i "%~1"=="--tray" (
    start "" ".venv\Scripts\pythonw.exe" -m netsentry --tray %2 %3 %4
    exit /b
)
echo Starting NetSentry - dashboard opens at http://127.0.0.1:8765/
".venv\Scripts\python.exe" -m netsentry %*
pause
