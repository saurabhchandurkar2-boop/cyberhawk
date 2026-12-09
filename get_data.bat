@echo off
cd /d "%~dp0"
set "PY=python"
if exist .venv\Scripts\python.exe set "PY=.venv\Scripts\python.exe"
"%PY%" -m pip install "pyarrow>=26" || goto end
"%PY%" get_data.py || goto end
"%PY%" -m cyberhawk train-real data
:end
pause
