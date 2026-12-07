@echo off
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" py -3.11 -m venv .venv
if not exist ".venv\Scripts\python.exe" goto error
".venv\Scripts\python.exe" gui.py
if errorlevel 1 goto error
exit /b 0
:error
pause
exit /b 1
