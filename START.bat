@echo off
REM Vantage - one-click start for Windows
REM Starts the API gateway and the web UI, then opens the browser.

setlocal
cd /d "%~dp0"

echo ============================================================
echo   VANTAGE - starting
echo ============================================================
echo.

REM --- dependency check -------------------------------------------------
where python >nul 2>nul
if errorlevel 1 (
    echo [X] Python tidak ditemukan di PATH. Install Python 3.11+ dulu.
    pause
    exit /b 1
)
where node >nul 2>nul
if errorlevel 1 (
    echo [X] Node.js tidak ditemukan di PATH. Install Node.js 18+ dulu.
    pause
    exit /b 1
)

if not exist "web\node_modules" (
    echo [..] web\node_modules belum ada, menjalankan npm install...
    pushd web
    call npm install --no-audit --no-fund
    popd
)

REM --- is the API already healthy? --------------------------------------
python -c "import sys,urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/health',timeout=3).status==200 else 1)" >nul 2>nul
if not errorlevel 1 (
    echo [!] API sudah berjalan di port 8080 - memakai yang sudah ada.
    goto start_web
)

echo [1/2] Menjalankan API gateway di http://127.0.0.1:8080
start "Vantage API" cmd /k "python -m uvicorn api.server:app --host 127.0.0.1 --port 8080"

echo [..] Menunggu API siap...
set /a tries=0
:wait_api
timeout /t 2 /nobreak >nul
set /a tries+=1
python -c "import sys,urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/health',timeout=3).status==200 else 1)" >nul 2>nul
if not errorlevel 1 goto api_ok
if %tries% GEQ 15 (
    echo [X] API tidak merespons setelah 30 detik.
    echo     Cek jendela "Vantage API" untuk pesan error.
    pause
    exit /b 1
)
goto wait_api
:api_ok
echo [ok] API siap.

:start_web
REM --- is the web UI already up? ----------------------------------------
python -c "import sys,urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:3000/',timeout=3).status==200 else 1)" >nul 2>nul
if not errorlevel 1 (
    echo [!] Web UI sudah berjalan di port 3000 - memakai yang sudah ada.
    goto open_browser
)

echo [2/2] Menjalankan web UI di http://localhost:3000
start "Vantage Web" cmd /k "cd /d %~dp0web && npm run dev"

echo [..] Menunggu web UI siap...
set /a tries=0
:wait_web
timeout /t 2 /nobreak >nul
set /a tries+=1
python -c "import sys,urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:3000/',timeout=3).status==200 else 1)" >nul 2>nul
if not errorlevel 1 goto web_ok
if %tries% GEQ 30 (
    echo [!] Web UI belum merespons setelah 60 detik - tetap membuka browser.
    goto open_browser
)
goto wait_web
:web_ok
echo [ok] Web UI siap.

:open_browser
echo.
echo ============================================================
echo   API : http://127.0.0.1:8080/health
echo   UI  : http://localhost:3000
echo ============================================================
start "" http://localhost:3000
echo.
echo Selesai. Tutup jendela "Vantage API" dan "Vantage Web" untuk mematikan.
echo.
pause
