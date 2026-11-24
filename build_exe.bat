@echo off
REM Builds the NetSentry Windows app:
REM   dist\NetSentry\NetSentry.exe            (portable folder - zip it or run it in place)
REM   dist\NetSentry-Setup-<version>.exe      (installer, if Inno Setup 6 is installed:  winget install JRSoftware.InnoSetup)
REM Needs Python 3.10+ (python.org, "Add to PATH"). Takes a few minutes the first time.
setlocal
cd /d "%~dp0"
where python >nul 2>&1 || (echo Python 3.10+ is required: https://www.python.org/downloads/ & pause & exit /b 1)

if not exist ".venv-build\Scripts\python.exe" (
  echo Creating build environment...
  python -m venv .venv-build || (pause & exit /b 1)
)
set PY=.venv-build\Scripts\python.exe
%PY% -m pip install --upgrade pip >nul
%PY% -m pip install -r requirements.txt "pyinstaller>=6.10,<7" || (pause & exit /b 1)
%PY% packaging\make_version_info.py || (pause & exit /b 1)
%PY% packaging\make_icons.py || (pause & exit /b 1)
for /f "delims=" %%v in ('%PY% -c "import netsentry; print(netsentry.__version__)"') do set VER=%%v

echo Building NetSentry %VER% ...
%PY% -m PyInstaller --noconfirm --clean --distpath dist --workpath build packaging\netsentry.spec || (pause & exit /b 1)

set ISCC=
for %%P in ("%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe" "%ProgramFiles%\Inno Setup 6\ISCC.exe" "%LocalAppData%\Programs\Inno Setup 6\ISCC.exe") do if exist "%%~P" set "ISCC=%%~P"
if defined ISCC (
  "%ISCC%" /Q /DMyAppVersion=%VER% packaging\installer.iss || (pause & exit /b 1)
  echo.
  echo Installer: dist\NetSentry-Setup-%VER%.exe
) else (
  echo.
  echo Inno Setup 6 not found, so no installer was made. Install it with:  winget install JRSoftware.InnoSetup
  echo and run this script again. The portable app is ready in dist\NetSentry\ - start NetSentry.exe.
)
pause
