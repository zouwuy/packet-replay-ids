@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" py -3.11 -m venv .venv
if not exist ".venv\Scripts\python.exe" goto error
".venv\Scripts\python.exe" app.py analyze data\mixed.pcap -o output\demo
if errorlevel 1 goto error
start "" "%CD%\output\demo\report.html"
exit /b 0
:error
echo Demo failed. Check Python 3.11 and the console output.
pause
exit /b 1
