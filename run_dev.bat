@echo off
cd /d "%~dp0"
REM Run the app without building (needs build.bat to have run once, for .venv)
if exist ".venv\Scripts\python.exe" ( ".venv\Scripts\python.exe" app.py ) else ( python app.py )
