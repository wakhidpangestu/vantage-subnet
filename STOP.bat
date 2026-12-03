@echo off
REM Vantage - stop everything started by START.bat
REM Kills the whole process tree: `next dev` spawns child processes, so killing only the
REM parent leaves the web server running.

echo Menghentikan Vantage...
echo.

powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$targets = Get-CimInstance Win32_Process | Where-Object { " ^
  "  $_.CommandLine -and (" ^
  "    $_.CommandLine -like '*uvicorn api.server:app*' -or " ^
  "    $_.CommandLine -like '*next dev*' -or " ^
  "    $_.CommandLine -like '*next-server*' -or " ^
  "    $_.CommandLine -like '*vantage-subnet*web*' " ^
  "  ) }; " ^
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
  "$busy = Get-NetTCPConnection -LocalPort 8080,3000 -State Listen -ErrorAction SilentlyContinue; " ^
  "if ($busy) { Write-Host '  [!] Masih ada yang memegang port:'; $busy | ForEach-Object { Write-Host ('      port ' + $_.LocalPort + ' -> PID ' + $_.OwningProcess) } } " ^
  "else { Write-Host '  [ok] Port 8080 dan 3000 bebas.' }"

echo.
echo Selesai.
timeout /t 3 /nobreak >nul
