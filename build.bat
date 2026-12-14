@echo off
setlocal
cd /d "%~dp0"
title ThirdEYE - Build

echo ============================================
echo    ThirdEYE  -  building ThirdEYE.exe
echo ============================================
echo.

where python >nul 2>nul
if errorlevel 1 goto nopython

echo [1/4] Creating a private Python environment (.venv) ...
if not exist ".venv\Scripts\python.exe" python -m venv .venv
if errorlevel 1 goto fail

echo [2/4] Installing libraries (first time takes a few minutes, needs internet) ...
".venv\Scripts\python.exe" -m pip install --upgrade pip >nul
".venv\Scripts\python.exe" -m pip install -r requirements-desktop.txt
if errorlevel 1 goto fail

echo [3/4] Building ThirdEYE.exe ...
".venv\Scripts\python.exe" -m PyInstaller --noconfirm --clean ThirdEYE.spec
if errorlevel 1 goto fail

echo [4/4] Preparing the program folder ...
if exist ".env" if not exist "dist\.env" copy ".env" "dist\.env" >nul
if not exist "dist\env_example.txt" copy "env_example.txt" "dist\env_example.txt" >nul

echo.
echo ============================================
echo    DONE!  Your program:  dist\ThirdEYE.exe
echo    Secrets (Gmail / API key) go in  dist\.env  next to the exe.
echo ============================================
explorer dist
pause
exit /b 0

:nopython
echo [X] Python is not installed. Install it from python.org and tick
echo     "Add python.exe to PATH", then run build.bat again.
pause
exit /b 1

:fail
echo.
echo [X] Something failed. Copy the messages above and send them to Claude.
pause
exit /b 1
