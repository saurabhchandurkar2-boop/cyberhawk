@echo off
where ollama >nul 2>nul
if errorlevel 1 goto missing
echo Downloading the local model (about 2 GB). Keep this window open.
ollama pull llama3.2:3b
echo.
echo Done. Restart run_windows.bat and open the Incidents page.
goto end
:missing
echo Ollama is not installed. Install it from https://ollama.com, then run this file again.
:end
pause
