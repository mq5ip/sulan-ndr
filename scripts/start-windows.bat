@echo off
setlocal
chcp 65001 >nul
cd /d "%~dp0\.."
set "ROOT=%CD%"
set "PYTHONDONTWRITEBYTECODE=1"
set "PY=%ROOT%\.venv\Scripts\python.exe"
set "PORT=%~1"
if "%PORT%"=="" set "PORT=8000"

if not exist "%ROOT%\frontend\dist\index.html" (
  echo [WARN] frontend\dist\index.html missing, trying to build with npm ...
  where npm >nul 2>&1
  if errorlevel 1 (
    echo [ERROR] npm not found and frontend\dist is missing. Build frontend on a machine with Node first: npm ci and npm run build
    exit /b 1
  )
  pushd "%ROOT%\frontend"
  call npm ci
  if errorlevel 1 call npm install
  call npm run build
  if errorlevel 1 (
    popd
    echo [ERROR] frontend build failed
    exit /b 1
  )
  popd
)

if not exist "%PY%" (
  echo [INFO] Creating virtualenv .venv ...
  where py >nul 2>&1
  if not errorlevel 1 (
    py -3 -m venv "%ROOT%\.venv"
  ) else (
    python -m venv "%ROOT%\.venv"
  )
)
if not exist "%PY%" (
  echo [ERROR] Failed to create virtualenv: install Python 3.11+ and make sure python is in PATH
  exit /b 1
)

if not exist "%ROOT%\.venv\Scripts\uvicorn.exe" (
  echo [INFO] Installing backend\requirements.txt ...
  "%PY%" -m pip install -r "%ROOT%\backend\requirements.txt"
  if errorlevel 1 (
    echo [ERROR] pip install failed
    exit /b 1
  )
)

if not exist "%ROOT%\data" mkdir "%ROOT%\data"
set "NDR_ENV=development"
set "NDR_DEMO_MODE=true"
set "NDR_SEED_DEMO=true"
set "NDR_DATA_DIR=%ROOT%\data"
set "NDR_HTTP_HOST=127.0.0.1"
set "NDR_HTTP_PORT=%PORT%"

powershell -NoProfile -ExecutionPolicy Bypass -Command "$p = Start-Process -FilePath '%PY%' -ArgumentList @('-m','uvicorn','app.main:app','--app-dir','backend','--host','127.0.0.1','--port','%PORT%') -WorkingDirectory '%ROOT%' -PassThru -WindowStyle Hidden -RedirectStandardOutput '%ROOT%\data\uvicorn.out.log' -RedirectStandardError '%ROOT%\data\uvicorn.err.log'; Set-Content -Path '%ROOT%\data\ndr.pid' -Value $p.Id -Encoding ascii; Write-Host ('[OK] Sulan NDR started, PID=' + $p.Id)"
if errorlevel 1 (
  echo [ERROR] Failed to start uvicorn; see data\uvicorn.err.log
  exit /b 1
)
echo.
echo [OK] Sulan NDR started in demo mode (NDR_DEMO_MODE=true)
echo     URL: http://127.0.0.1:%PORT%/
echo     Initial admin: admin (random password written to data\initial_admin_password.txt; change on first login)
echo     Logs: %ROOT%\data\uvicorn.out.log and uvicorn.err.log
echo     Stop: scripts\stop-windows.bat
exit /b 0
