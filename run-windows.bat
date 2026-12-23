@echo off
setlocal
set "ROOT_DIR=%~dp0"
if "%ROOT_DIR:~-1%"=="\" set "ROOT_DIR=%ROOT_DIR:~0,-1%"

where python >nul 2>nul
if errorlevel 1 (
  echo [ERROR] Python is required to run the Airlock backend.
  exit /b 1
)

where node >nul 2>nul
if errorlevel 1 (
  echo [ERROR] Node.js is required to run the Airlock web console.
  exit /b 1
)

set "PYTHONPATH=%ROOT_DIR%\src;%PYTHONPATH%"
if "%AIRLOCK_API_URL%"=="" set "AIRLOCK_API_URL=http://127.0.0.1:8080"

echo Starting Airlock Python backend on http://127.0.0.1:8080 ...
start "Airlock Backend (127.0.0.1:8080)" /min cmd /c "cd /d "%ROOT_DIR%" && python -m airlock serve --host 127.0.0.1 --port 8080"

powershell -NoProfile -Command "for($i=0;$i -lt 30;$i++){try{$r=Invoke-WebRequest -Uri 'http://127.0.0.1:8080/healthz' -UseBasicParsing -TimeoutSec 1;if($r.StatusCode -eq 200){break}}catch{};Start-Sleep -Milliseconds 500}"

start "" /b cmd /c "timeout /t 1 /nobreak >nul & start "" "http://127.0.0.1:4173""
cd /d "%ROOT_DIR%\web"
node server.mjs
