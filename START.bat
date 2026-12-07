@echo off
REM Vantage - one-click start for Windows
REM Default: Native Rust single-binary cluster (rust\target\release\vantage.exe cluster)
REM Optional flags:
REM   --python    Launch the legacy Python cluster (scripts\run_local_cluster.py)
REM   --rebuild   Force rebuild of the Rust release binary
REM   --no-wait   Skip interactive pause prompts
REM   --headless  Skip browser launch and interactive pause prompts

setlocal EnableExtensions
cd /d "%~dp0"

set "USE_PYTHON=0"
set "REBUILD=0"
set "NO_WAIT=0"
set "HEADLESS=0"

:parse_args
if "%~1"=="" goto args_done
if /i "%~1"=="--python" set "USE_PYTHON=1"
if /i "%~1"=="--rebuild" set "REBUILD=1"
if /i "%~1"=="--no-wait" set "NO_WAIT=1"
if /i "%~1"=="--headless" (
    set "HEADLESS=1"
    set "NO_WAIT=1"
)
shift
goto parse_args
:args_done

echo ============================================================
echo   VANTAGE - Local Subnet Cluster Startup
echo ============================================================
echo.

where node >nul 2>nul
if errorlevel 1 (
    echo [X] Node.js not found in PATH. Install Node.js 20+ first.
    call :maybe_pause
    exit /b 1
)

set "PKG_MGR="
where pnpm >nul 2>nul
if not errorlevel 1 (
    set "PKG_MGR=pnpm"
)

if not exist "web\node_modules" (
    if not defined PKG_MGR (
        echo [X] pnpm not found in PATH and web\node_modules is missing.
        echo     Install pnpm first ^(e.g. npm install -g pnpm^) to avoid overwriting pnpm-lock.yaml.
        call :maybe_pause
        exit /b 1
    )
    echo [..] web\node_modules not found, installing frontend dependencies with pnpm...
    call pnpm --dir web install --frozen-lockfile
    if errorlevel 1 (
        echo [X] pnpm install failed.
        call :maybe_pause
        exit /b 1
    )
)

if not defined PKG_MGR (
    set "PKG_MGR=npm"
)

REM --- 1/2: Backend Subnet Cluster (Canary + 5 Miners + Validator + API) ----
powershell -NoProfile -ExecutionPolicy Bypass -Command "try { $r = Invoke-WebRequest -UseBasicParsing -Uri 'http://127.0.0.1:8080/health' -TimeoutSec 2; if ($r.StatusCode -eq 200) { exit 0 } else { exit 1 } } catch { exit 1 }" >nul 2>nul
if not errorlevel 1 (
    echo [!] API gateway already running on port 8080 - reusing existing cluster.
    goto start_web
)

powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$ports = 8080,8090,8091,8092,8093,8094,8095; " ^
  "$busy = Get-NetTCPConnection -LocalPort $ports -State Listen -ErrorAction SilentlyContinue; " ^
  "if ($busy) { " ^
  "  Write-Host '[X] One or more cluster ports are already in use:'; " ^
  "  $busy | Sort-Object LocalPort -Unique | ForEach-Object { " ^
  "    $proc = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue; " ^
  "    $pname = if ($proc) { $proc.ProcessName } else { 'unknown' }; " ^
  "    Write-Host ('    port ' + $_.LocalPort + ' -> PID ' + $_.OwningProcess + ' (' + $pname + ')') " ^
  "  }; " ^
  "  Write-Host '    Run STOP.bat first or free these ports before starting the cluster.'; " ^
  "  exit 1 " ^
  "}"
if errorlevel 1 (
    call :maybe_pause
    exit /b 1
)

if "%USE_PYTHON%"=="1" goto start_python_cluster

set "RUST_BIN=%~dp0rust\target\release\vantage.exe"
set "NEED_RUST_BUILD=0"
if "%REBUILD%"=="1" set "NEED_RUST_BUILD=1"
if not exist "%RUST_BIN%" set "NEED_RUST_BUILD=1"
if "%NEED_RUST_BUILD%"=="0" (
    powershell -NoProfile -ExecutionPolicy Bypass -Command ^
      "$bin = Get-Item -LiteralPath '%RUST_BIN%' -ErrorAction SilentlyContinue; " ^
      "if (-not $bin) { exit 1 }; " ^
      "$newer = Get-ChildItem -Path '%~dp0rust' -Recurse -File -Include *.rs,Cargo.toml,Cargo.lock | Where-Object { $_.FullName -notmatch '\\target\\' -and $_.LastWriteTimeUtc -gt $bin.LastWriteTimeUtc } | Select-Object -First 1; " ^
      "if ($newer) { Write-Host ('[..] Rust sources changed (' + $newer.Name + '); rebuilding...'); exit 1 } else { exit 0 }"
    if errorlevel 1 set "NEED_RUST_BUILD=1"
)
if "%NEED_RUST_BUILD%"=="1" (
    echo [..] Building native Rust engine in release mode...
    set "PATH=%USERPROFILE%\.cargo\bin;%PATH%"
    where cargo >nul 2>nul
    if errorlevel 1 (
        echo [X] cargo not found in PATH or %USERPROFILE%\.cargo\bin.
        echo     Install Rust or run START.bat --python for the legacy Python cluster.
        call :maybe_pause
        exit /b 1
    )
    cargo build --release --manifest-path "%~dp0rust\Cargo.toml"
    if errorlevel 1 (
        echo [X] Rust release build failed.
        call :maybe_pause
        exit /b 1
    )
)

echo [1/2] Starting Vantage Rust Cluster (Canary :8090, Miners :8091-8095, API :8080)...
start "Vantage Rust Cluster (:8080/:8090-8095)" /D "%~dp0" cmd /k "rust\target\release\vantage.exe cluster --no-web"
goto wait_for_api_loop

:start_python_cluster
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
    call :maybe_pause
    exit /b 1
)
echo [ok] Using Python: "%PYTHON_EXE%"
echo [1/2] Starting legacy Python subnet cluster (Canary :8090, Miners :8091-8095, API :8080)...
start "Vantage Python Cluster (:8080/:8090-8095)" /D "%~dp0" cmd /k ""%PYTHON_EXE%" scripts\run_local_cluster.py --no-web"

:wait_for_api_loop
echo [..] Waiting for API gateway and validator state to become ready...
set /a tries=0
:wait_api
powershell -NoProfile -Command "Start-Sleep -Seconds 1"
set /a tries+=1
powershell -NoProfile -ExecutionPolicy Bypass -Command "try { $r = Invoke-WebRequest -UseBasicParsing -Uri 'http://127.0.0.1:8080/health' -TimeoutSec 2; if ($r.StatusCode -eq 200) { exit 0 } else { exit 1 } } catch { exit 1 }" >nul 2>nul
if not errorlevel 1 goto api_ok
if %tries% GEQ 60 (
    echo [X] API gateway did not respond within 60 seconds.
    echo     Check the Vantage Cluster window for error details.
    call :maybe_pause
    exit /b 1
)
goto wait_api
:api_ok
echo [ok] Local subnet cluster and API gateway are ready.

:start_web
REM --- 2/2: Web UI (port 3000) ----------------------------------------------
powershell -NoProfile -ExecutionPolicy Bypass -Command "try { $r = Invoke-WebRequest -UseBasicParsing -Uri 'http://127.0.0.1:3000/' -TimeoutSec 2; if ($r.StatusCode -eq 200) { exit 0 } else { exit 1 } } catch { exit 1 }" >nul 2>nul
if not errorlevel 1 (
    echo [!] Web UI already running on port 3000 - reusing existing server.
    goto open_browser
)

echo [2/2] Starting Next.js web UI at http://localhost:3000 (%PKG_MGR%)...
if /i "%PKG_MGR%"=="pnpm" (
    start "Vantage Next.js UI (:3000)" /D "%~dp0" cmd /k "pnpm --dir web dev"
) else (
    start "Vantage Next.js UI (:3000)" /D "%~dp0" cmd /k "npm --prefix web run dev"
)

echo [..] Waiting for Next.js web UI to become ready...
set /a tries=0
:wait_web
powershell -NoProfile -Command "Start-Sleep -Seconds 2"
set /a tries+=1
powershell -NoProfile -ExecutionPolicy Bypass -Command "try { $r = Invoke-WebRequest -UseBasicParsing -Uri 'http://127.0.0.1:3000/' -TimeoutSec 2; if ($r.StatusCode -eq 200) { exit 0 } else { exit 1 } } catch { exit 1 }" >nul 2>nul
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
if "%HEADLESS%"=="0" (
    start "" http://localhost:3000
)
echo.
echo Done. Run STOP.bat or close the Vantage windows to shut down the cluster.
echo.
call :maybe_pause
exit /b 0

:maybe_pause
if "%NO_WAIT%"=="1" goto :eof
powershell -NoProfile -Command "if ([Console]::IsInputRedirected) { exit 1 } else { exit 0 }" >nul 2>nul
if errorlevel 1 goto :eof
pause
goto :eof
