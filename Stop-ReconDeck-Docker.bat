@echo off
setlocal
cd /d "%~dp0"
docker compose down
if errorlevel 1 (
  echo Could not stop ReconDeck. Make sure Docker Desktop is running.
  pause
  exit /b 1
)
echo ReconDeck stopped. Local data remains in the recondeck-data folder.
