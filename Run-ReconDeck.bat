@echo off
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo ReconDeck is not set up yet. Follow the Windows setup steps in README.md first.
  pause
  exit /b 1
)
echo Starting ReconDeck with the project virtual environment...
.venv\Scripts\python.exe app.py
pause
