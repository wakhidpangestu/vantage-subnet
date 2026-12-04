@echo off
REM Vantage - stop everything started by START.bat
REM Matches this repository directory dynamically so unrelated Next.js apps are untouched.

setlocal
set "REPO_DIR=%~dp0"
if "%REPO_DIR:~-1%"=="\" set "REPO_DIR=%REPO_DIR:~0,-1%"

echo Menghentikan Vantage di "%REPO_DIR%"...
echo.

powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$repo = [System.IO.Path]::GetFullPath($env:REPO_DIR).TrimEnd('\'); " ^
  "$repoEsc = [Regex]::Escape($repo); " ^
  "$webEsc = [Regex]::Escape((Join-Path $repo 'web')); " ^
  "$targets = Get-CimInstance Win32_Process | Where-Object { " ^
  "  $cmd = $_.CommandLine; " ^
  "  if (-not $cmd) { return $false }; " ^
  "  $inRepo = ($cmd -imatch $repoEsc); " ^
  "  $inWeb = ($cmd -imatch $webEsc); " ^
  "  ($cmd -ilike '*canary_server.py*') -or " ^
  "  ($cmd -ilike '*uvicorn api.server:app*') -or " ^
  "  ($inWeb -and ($cmd -ilike '*next*' -or $cmd -ilike '*pnpm*dev*' -or $cmd -ilike '*npm*run*dev*')) -or " ^
  "  ($inRepo -and ($cmd -ilike '*Vantage Canary*' -or $cmd -ilike '*Vantage API*' -or $cmd -ilike '*Vantage Web*')) " ^
  "}; " ^
  "if (-not $targets) { Write-Host '  Tidak ada proses Vantage yang berjalan.'; exit 0 } " ^
  "foreach ($p in $targets) { " ^
  "  try { " ^
  "    & taskkill /PID $p.ProcessId /T /F 2>&1 | Out-Null; " ^
  "    Write-Host ('  dihentikan (pohon proses): PID ' + $p.ProcessId) " ^
  "  } catch { } " ^
  "}"

echo.
echo Memverifikasi port sudah bebas...
timeout /t 3 /nobreak >nul

powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$busy = Get-NetTCPConnection -LocalPort 8090,8080,3000 -State Listen -ErrorAction SilentlyContinue; " ^
  "if ($busy) { Write-Host '  [!] Masih ada yang memegang port:'; $busy | ForEach-Object { Write-Host ('      port ' + $_.LocalPort + ' -> PID ' + $_.OwningProcess) } } " ^
  "else { Write-Host '  [ok] Port 8090, 8080, dan 3000 bebas.' }"

echo.
echo Selesai.
timeout /t 3 /nobreak >nul
