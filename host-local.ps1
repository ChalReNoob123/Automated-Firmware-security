# SentinelForge - 24/7 supervised local hosting with persistent PostgreSQL.
# Usage:
#   powershell -ExecutionPolicy Bypass -File host-local.ps1          # start Postgres + API :4001 + Web :3006
#   powershell -ExecutionPolicy Bypass -File host-local.ps1 -Rebuild # force rebuild before hosting
#   powershell -ExecutionPolicy Bypass -File host-local.ps1 -Stop    # stop supervisor and hosted services cleanly
param(
  [switch]$Stop,
  [switch]$Rebuild
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path

function Get-PidsOnPort([int]$port) {
  $out = netstat -ano -p tcp | Select-String 'LISTENING' | Select-String ":$port\s"
  $out | ForEach-Object { ($_ -split '\s+' | Where-Object { $_ } | Select-Object -Last 1) } | Sort-Object -Unique
}

function Stop-SupervisorProcesses {
  $procs = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
    $_.CommandLine -and ($_.CommandLine -match 'scripts[/\\]host-24x7\.mjs')
  }
  foreach ($p in $procs) {
    try {
      Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue
      Write-Host "stopped supervisor pid $($p.ProcessId)"
    } catch { }
  }
}

if ($Stop) {
  # Stop parent supervisor first so it cannot auto-respawn killed children.
  Stop-SupervisorProcesses
  Start-Sleep -Milliseconds 400
  foreach ($port in @(3006, 4001, 5432)) {
    foreach ($procId in Get-PidsOnPort $port) {
      if ([int]$procId -gt 0) {
        try {
          Stop-Process -Id $procId -Force -ErrorAction SilentlyContinue
          Write-Host "stopped pid $procId (port $port)"
        } catch { }
      }
    }
  }
  exit 0
}

foreach ($port in @(4001, 3006, 5432)) {
  $pids = Get-PidsOnPort $port
  if ($pids) {
    Write-Host "port $port already in use by pid(s): $($pids -join ', ') - stop first with -Stop"
    exit 1
  }
}

$nodeCmd = if ($Rebuild) { 'node scripts/host-24x7.mjs --rebuild' } else { 'node scripts/host-24x7.mjs' }
Start-Process powershell -WorkingDirectory $root -ArgumentList '-NoExit', '-Command', $nodeCmd | Out-Null

Write-Host 'waiting for API http://localhost:4001/health and Web http://localhost:3006/login ...'
$ok = $false
for ($i = 0; $i -lt 45; $i++) {
  try {
    (Invoke-WebRequest -UseBasicParsing 'http://localhost:4001/health' -TimeoutSec 3).Content | Out-Null
    (Invoke-WebRequest -UseBasicParsing 'http://localhost:3006/login' -TimeoutSec 3).Content | Out-Null
    $ok = $true
    break
  } catch {
    Start-Sleep -Seconds 2
  }
}
if (-not $ok) {
  Write-Host 'Services did not come up in time - inspect logs/host-24x7.log'
  exit 1
}

Write-Host ''
Write-Host 'SentinelForge 24/7 server + PostgreSQL DB is active:'
Write-Host '  Web       http://localhost:3006/login'
Write-Host '  API       http://localhost:4001/health'
Write-Host '  Database  127.0.0.1:5432/sentinelforge (persisted under .pgdata/postgres)'
