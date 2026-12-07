@echo off
REM Vantage - stop all Rust, Python, and Next.js cluster processes started from this repository.
REM Matches processes strictly within this repository path.

setlocal EnableExtensions
set "REPO_DIR=%~dp0"
if "%REPO_DIR:~-1%"=="\" set "REPO_DIR=%REPO_DIR:~0,-1%"

echo Stopping Vantage processes in "%REPO_DIR%"...
echo.

powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$repo = [System.IO.Path]::GetFullPath($env:REPO_DIR).TrimEnd('\'); " ^
  "$repoEsc = [Regex]::Escape($repo); " ^
  "$webEsc = [Regex]::Escape((Join-Path $repo 'web')); " ^
  "$procs = Get-CimInstance Win32_Process; " ^
  "$byPid = @{}; foreach ($p in $procs) { $byPid[[int]$p.ProcessId] = $p }; " ^
  "$seedIds = New-Object System.Collections.Generic.HashSet[int]; " ^
  "foreach ($p in $procs) { " ^
  "  $cmd = $p.CommandLine; " ^
  "  $exe = $p.ExecutablePath; " ^
  "  $name = $p.Name; " ^
  "  if (-not $cmd -and -not $exe) { continue }; " ^
  "  $inRepo = ($cmd -and ($cmd -imatch $repoEsc)) -or ($exe -and ($exe -imatch $repoEsc)); " ^
  "  if (-not $inRepo) { continue }; " ^
  "  $inWeb = $cmd -and ($cmd -imatch $webEsc); " ^
  "  $isRust = ($name -ieq 'vantage.exe') -and $inRepo; " ^
  "  $isCluster = ( " ^
  "    ($cmd -ilike '*vantage.exe*') -or " ^
  "    ($cmd -ilike '*run_local_cluster.py*') -or " ^
  "    ($cmd -ilike '*canary_server*') -or " ^
  "    ($cmd -ilike '*miner_main*') -or " ^
  "    ($cmd -ilike '*vantage-miner*') -or " ^
  "    ($cmd -ilike '*subnet.cli*') -or " ^
  "    ($cmd -ilike '*uvicorn*api.server:app*') -or " ^
  "    ($cmd -ilike '*Vantage Rust Cluster*') -or " ^
  "    ($cmd -ilike '*Vantage Python Cluster*') -or " ^
  "    ($cmd -ilike '*Vantage Cluster*') -or " ^
  "    ($cmd -ilike '*Vantage Canary*') -or " ^
  "    ($cmd -ilike '*Vantage API*') -or " ^
  "    ($cmd -ilike '*Vantage Next.js UI*') -or " ^
  "    ($cmd -ilike '*Vantage Web*') " ^
  "  ); " ^
  "  $isWeb = $inWeb -and ($cmd -ilike '*next*' -or $cmd -ilike '*pnpm*dev*' -or $cmd -ilike '*npm*run*dev*'); " ^
  "  $isLaunchCmd = ($name -ieq 'cmd.exe') -and $cmd -and ( " ^
  "    ($cmd -ilike '*vantage.exe*cluster*') -or " ^
  "    ($cmd -ilike '*run_local_cluster.py*') -or " ^
  "    ($cmd -ilike '*pnpm*--dir*web*dev*') -or " ^
  "    ($cmd -ilike '*npm*--prefix*web*run*dev*') " ^
  "  ); " ^
  "  if ($isRust -or $isCluster -or $isWeb -or $isLaunchCmd) { [void]$seedIds.Add([int]$p.ProcessId) } " ^
  "}; " ^
  "$extraParents = New-Object System.Collections.Generic.List[int]; " ^
  "foreach ($procId in $seedIds) { " ^
  "  $cur = $byPid[$procId]; " ^
  "  if ($cur -and $cur.ParentProcessId) { " ^
  "    $parent = $byPid[[int]$cur.ParentProcessId]; " ^
  "    $parentInRepo = $parent -and $parent.CommandLine -and ($parent.CommandLine -imatch $repoEsc); " ^
  "    if ($parentInRepo -and ($parent.Name -ieq 'cmd.exe') -and ( " ^
  "      ($parent.CommandLine -ilike '*vantage.exe*cluster*') -or " ^
  "      ($parent.CommandLine -ilike '*run_local_cluster.py*') -or " ^
  "      ($parent.CommandLine -ilike '*pnpm*--dir*web*dev*') -or " ^
  "      ($parent.CommandLine -ilike '*npm*--prefix*web*run*dev*') " ^
  "    )) { $extraParents.Add([int]$parent.ProcessId) } " ^
  "  } " ^
  "}; " ^
  "foreach ($ep in $extraParents) { [void]$seedIds.Add($ep) }; " ^
  "if ($seedIds.Count -eq 0) { Write-Host '  No matching Vantage processes are running.'; exit 0 }; " ^
  "foreach ($procId in $seedIds) { " ^
  "  if (-not (Get-Process -Id $procId -ErrorAction SilentlyContinue)) { continue }; " ^
  "  try { " ^
  "    & taskkill /PID $procId /T /F 2>&1 | Out-Null; " ^
  "    if ($LASTEXITCODE -eq 0) { Write-Host ('  Stopped process tree: PID ' + $procId) } " ^
  "  } catch { } " ^
  "}"

echo.
echo Verifying cluster ports are free...
powershell -NoProfile -Command "Start-Sleep -Seconds 2"

powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$ports = 8090,8091,8092,8093,8094,8095,8080,3000; " ^
  "$busy = Get-NetTCPConnection -LocalPort $ports -State Listen -ErrorAction SilentlyContinue; " ^
  "if ($busy) { " ^
  "  Write-Host '  [X] Still listening on cluster ports:'; " ^
  "  $busy | ForEach-Object { Write-Host ('      port ' + $_.LocalPort + ' -> PID ' + $_.OwningProcess) }; " ^
  "  exit 1 " ^
  "} else { " ^
  "  Write-Host '  [ok] Ports 8090-8095, 8080, and 3000 are free.'; " ^
  "  exit 0 " ^
  "}"
if errorlevel 1 (
  echo.
  echo [X] One or more Vantage cluster ports remain bound.
  exit /b 1
)

echo.
echo Done.
exit /b 0
