@echo off
setlocal
set "SCRIPT_DIR=%~dp0"
for %%I in ("%SCRIPT_DIR%..") do set "ROOT_DIR=%%~fI"

where python >nul 2>nul
if errorlevel 1 (
  echo [ERROR] Python is required.
  exit /b 1
)

set "PYTHONPATH=%ROOT_DIR%\src;%ROOT_DIR%;%PYTHONPATH%"
python "%SCRIPT_DIR%run_attack_unguarded.py" %*
