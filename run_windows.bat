@echo off
cd /d "%~dp0"
if not exist .venv\Scripts\python.exe python -m venv .venv
set "PY=python"
if exist .venv\Scripts\python.exe set "PY=.venv\Scripts\python.exe"
"%PY%" -m pip install -r requirements.txt
"%PY%" -m cyberhawk serve
pause
