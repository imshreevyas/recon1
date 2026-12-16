@echo off
setlocal
cd /d "%~dp0"

where docker >nul 2>nul
if errorlevel 1 (
  echo Docker was not found. Install Docker Desktop and start it, then retry.
  pause
  exit /b 1
)

docker info >nul 2>nul
if errorlevel 1 (
  echo Docker Desktop is installed but is not running. Start Docker Desktop and retry.
  pause
  exit /b 1
)

if not exist "recondeck-data" mkdir "recondeck-data"

echo Downloading the ReconDeck image if needed...
docker compose pull
if errorlevel 1 goto :failed

echo Starting ReconDeck...
docker compose up -d
if errorlevel 1 goto :failed

echo.
echo ReconDeck is starting at http://127.0.0.1:8888
start "" "http://127.0.0.1:8888"
exit /b 0

:failed
echo.
echo Could not start ReconDeck. Check that port 8888 is free and Docker Desktop is running.
pause
exit /b 1
