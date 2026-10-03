$ErrorActionPreference = 'Stop'
$ProjectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$Backend = Join-Path $ProjectRoot 'backend'
$Venv = Join-Path $Backend '.venv'
$Python = Join-Path $Venv 'Scripts\python.exe'
if (Test-Path (Join-Path $Backend '.env')) {
  Get-Content (Join-Path $Backend '.env') | ForEach-Object {
    if ($_ -match '^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)\s*$' -and $Matches[1] -notmatch '^(PYTHON|PATH|PATHEXT|COMSPEC|SYSTEMROOT)$') {
      [Environment]::SetEnvironmentVariable($Matches[1], $Matches[2].Trim('"', "'"), 'Process')
    }
  }
}
$ApiHost = if ($env:SATARK_API_HOST) { $env:SATARK_API_HOST } else { '127.0.0.1' }
$ApiPort = if ($env:SATARK_API_PORT) { $env:SATARK_API_PORT } else { '8000' }
$PortProbe = [System.Net.Sockets.TcpClient]::new()
$PortBusy = $false
try { $PortProbe.Connect('127.0.0.1', [int]$ApiPort); $PortBusy = $PortProbe.Connected } catch { $PortBusy = $false } finally { $PortProbe.Dispose() }
if ($PortBusy) {
  $ExistingService = $null
  $ExistingVersion = $null
  try {
    $ExistingHealth = Invoke-RestMethod -Uri "http://127.0.0.1:$ApiPort/health" -TimeoutSec 2
    $ExistingService = $ExistingHealth.service
    $ExistingVersion = $ExistingHealth.version
  } catch { }
  if (-not $ExistingService) {
    try {
      $ExistingHealth = Invoke-RestMethod -Uri "http://127.0.0.1:$ApiPort/api/health" -TimeoutSec 2
      $ExistingService = $ExistingHealth.service
      $ExistingVersion = $ExistingHealth.version
    } catch { }
  }
  if ($ExistingService -like 'SATARK*' -and $ExistingVersion -eq '1.1.0') {
    Write-Host "SATARK is already running at http://127.0.0.1:$ApiPort"
    return
  }
  if ($ExistingService -like 'SATARK*') {
    $CandidatePort = [int]$ApiPort + 1
    while ($CandidatePort -lt 9000) {
      $CandidateProbe = [System.Net.Sockets.TcpClient]::new()
      $CandidateBusy = $false
      try { $CandidateProbe.Connect('127.0.0.1', $CandidatePort); $CandidateBusy = $CandidateProbe.Connected } catch { $CandidateBusy = $false } finally { $CandidateProbe.Dispose() }
      if (-not $CandidateBusy) { break }
      $CandidatePort++
    }
    if ($CandidatePort -ge 9000) { throw 'No free local SATARK port was found between the configured port and 8999.' }
    $ApiPort = [string]$CandidatePort
    $env:SATARK_API_PORT = $ApiPort
    $LocalOrigins = @($env:SATARK_ALLOWED_ORIGINS -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    $LocalOrigins += "http://127.0.0.1:$ApiPort", "http://localhost:$ApiPort"
    $env:SATARK_ALLOWED_ORIGINS = ($LocalOrigins | Select-Object -Unique) -join ','
    Write-Host "An older SATARK server is already using the configured port. Starting this version at http://127.0.0.1:$ApiPort instead."
  } else {
    throw "Port $ApiPort is already in use by another application. Stop it with Ctrl+C or set SATARK_API_PORT to a free port in backend/.env."
  }
}
if (-not (Test-Path $Python)) {
  python -m venv $Venv
  if ($LASTEXITCODE -ne 0) { throw 'Could not create the Python virtual environment.' }
  & $Python -m pip install --upgrade pip
  if ($LASTEXITCODE -ne 0) { throw 'Could not prepare pip.' }
  & $Python -m pip install -r (Join-Path $Backend 'requirements.txt')
  if ($LASTEXITCODE -ne 0) { throw 'Could not install SATARK dependencies.' }
}
if ($env:DATABASE_URL -match '^postgres(ql)?://') {
  & $Python -c "import importlib.util,sys;sys.exit(0 if importlib.util.find_spec('psycopg') else 1)"
  if ($LASTEXITCODE -ne 0) {
    & $Python -m pip install -r (Join-Path $Backend 'requirements-postgres.txt')
    if ($LASTEXITCODE -ne 0) { throw 'Could not install the optional PostgreSQL driver.' }
  }
}
Write-Host "SATARK is starting at http://127.0.0.1:$ApiPort"
Write-Host 'The first screenshot OCR request may take longer while the OCR model initializes.'
& $Python -m uvicorn app.main:app --app-dir $Backend --host $ApiHost --port $ApiPort
