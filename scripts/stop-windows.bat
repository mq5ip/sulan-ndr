@echo off
setlocal
chcp 65001 >nul
cd /d "%~dp0\.."
set "PIDFILE=%CD%\data\ndr.pid"
if not exist "%PIDFILE%" (
  echo [WARN] data\ndr.pid not found, service probably not started
  exit /b 0
)
set /p PID=<"%PIDFILE%"
if "%PID%"=="" (
  echo [WARN] data\ndr.pid is empty
  del /q "%PIDFILE%" >nul 2>&1
  exit /b 0
)
taskkill /PID %PID% /T /F >nul 2>&1
if errorlevel 1 (
  echo [WARN] process %PID% not running or already exited
) else (
  echo [OK] stopped Sulan NDR process tree PID=%PID%
)
del /q "%PIDFILE%" >nul 2>&1
exit /b 0
