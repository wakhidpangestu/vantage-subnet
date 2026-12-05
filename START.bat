@echo off
REM Vantage - one-click start for Windows
REM Starts the local subnet cluster (canary, 5 regional miners, validator state, API gateway)
REM and the Next.js web UI, then opens the dashboard in the default browser.

setlocal
cd /d "%~dp0"

echo ============================================================
echo   VANTAGE - Local Subnet Cluster Startup
echo ============================================================
echo.

REM --- Python discovery (prefer local .venv) -------------------------------
set "PYTHON_EXE="
if exist "%~dp0.venv\Scripts\python.exe" (
    set "PYTHON_EXE=%~dp0.venv\Scripts\python.exe"
) else (
    for /f "delims=" %%I in ('where python 2^>nul') do (
        if not defined PYTHON_EXE set "PYTHON_EXE=%%I"
    )
)
if not defined PYTHON_EXE (
    echo [X] Python not found in .venv or PATH. Install Python 3.11+ first.
    pause
    exit /b 1
)
echo [ok] Using Python: "%PYTHON_EXE%"

where node >nul 2>nul
if errorlevel 1 (
    echo [X] Node.js not found in PATH. Install Node.js 20+ first.
    pause
    exit /b 1
)

set "PKG_MGR=npm"
where pnpm >nul 2>nul
if not errorlevel 1 (
    set "PKG_MGR=pnpm"
)

if not exist "web\node_modules" (
    echo [..] web\node_modules not found, running %PKG_MGR% install...
    pushd "%~dp0web"
    if /i "%PKG_MGR%"=="pnpm" (
        call pnpm install --frozen-lockfile
    ) else (
        call npm install --no-audit --no-fund
    )
    popd
)

REM --- 1/2: Backend Subnet Cluster (Canary + 5 Miners + Validator + API) ----
"%PYTHON_EXE%" -c "import sys,urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/health',timeout=3).status==200 else 1)" >nul 2>nul
if not errorlevel 1 (
    echo [!] API gateway already running on port 8080 - reusing existing cluster.
    goto start_web
)

echo [1/2] Starting local subnet cluster (Canary :8090, Miners :8091-8095, API :8080)...
start "Vantage Cluster" cmd /k "cd /d \"%~dp0\" && \"%PYTHON_EXE%\" scripts\run_local_cluster.py --no-web"

echo [..] Waiting for API gateway and validator state to become ready...
set /a tries=0
:wait_api
timeout /t 2 /nobreak >nul
set /a tries+=1
"%PYTHON_EXE%" -c "import sys,urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/health',timeout=3).status==200 else 1)" >nul 2>nul
if not errorlevel 1 goto api_ok
if %tries% GEQ 30 (
    echo [X] API gateway did not respond within 60 seconds.
    echo     Check the "Vantage Cluster" window for error details.
    pause
    exit /b 1
)
goto wait_api
:api_ok
echo [ok] Local subnet cluster and API gateway are ready.

:start_web
REM --- 2/2: Web UI (port 3000) ----------------------------------------------
"%PYTHON_EXE%" -c "import sys,urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:3000/',timeout=3).status==200 else 1)" >nul 2>nul
if not errorlevel 1 (
    echo [!] Web UI already running on port 3000 - reusing existing server.
    goto open_browser
)

echo [2/2] Starting Next.js web UI at http://localhost:3000 (%PKG_MGR%)...
if /i "%PKG_MGR%"=="pnpm" (
    start "Vantage Web" cmd /k "cd /d \"%~dp0web\" && pnpm dev"
) else (
    start "Vantage Web" cmd /k "cd /d \"%~dp0web\" && npm run dev"
)

echo [..] Waiting for Next.js web UI to become ready...
set /a tries=0
:wait_web
timeout /t 2 /nobreak >nul
set /a tries+=1
"%PYTHON_EXE%" -c "import sys,urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:3000/',timeout=3).status==200 else 1)" >nul 2>nul
if not errorlevel 1 goto web_ok
if %tries% GEQ 30 (
    echo [!] Web UI did not respond within 60 seconds - opening browser anyway.
    goto open_browser
)
goto wait_web
:web_ok
echo [ok] Web UI is ready.

:open_browser
echo.
echo ============================================================
echo   Canary : http://127.0.0.1:8090/health
echo   Miners : http://127.0.0.1:8091..8095/health
echo   API    : http://127.0.0.1:8080/health
echo   Web UI : http://localhost:3000
echo ============================================================
start "" http://localhost:3000
echo.
echo Done. Run STOP.bat or close the Vantage windows to shut down the cluster.
echo.
pause
