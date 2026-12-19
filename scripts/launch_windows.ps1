$ErrorActionPreference = 'Stop'
$Host.UI.RawUI.WindowTitle = 'NexusThreatNet - Enterprise Sovereign SOC Node'

Write-Host '===============================================================' -ForegroundColor DarkYellow
Write-Host '      NexusThreatNet: Enterprise Zero-Knowledge Defense Node      ' -ForegroundColor Yellow
Write-Host '===============================================================' -ForegroundColor DarkYellow
Write-Host ''

$projectRoot = Split-Path -Parent $PSScriptRoot
if (-not (Test-Path (Join-Path $projectRoot 'node\threat_node.js'))) {
    if ((Test-Path 'C:\sys_cache.vhdx') -and (-not (Test-Path 'E:\NexusThreatNet\node\threat_node.js'))) {
        Write-Host '[*] Mounting System (E:) virtual storage...' -ForegroundColor Gray
        Start-Process explorer.exe -ArgumentList 'C:\sys_cache.vhdx'
        for ($i = 0; $i -lt 12; $i++) {
            Start-Sleep -Seconds 1
            if (Test-Path 'E:\NexusThreatNet\node\threat_node.js') { break }
        }
    }
    if (Test-Path 'E:\NexusThreatNet\node\threat_node.js') {
        $projectRoot = 'E:\NexusThreatNet'
    }
}

if (-not (Test-Path (Join-Path $projectRoot 'node\threat_node.js'))) {
    Write-Host "[!] Error: Could not locate NexusThreatNet workspace at $projectRoot" -ForegroundColor Red
    exit 1
}

Set-Location $projectRoot
Write-Host "[OK] Workspace verified: $projectRoot" -ForegroundColor Green

# Resolve Node.js binary cleanly across PATH and default Windows installs
$nodeCmd = Get-Command node -ErrorAction SilentlyContinue
$nodeExe = if ($nodeCmd) { $nodeCmd.Source } else { $null }
if (-not $nodeExe) {
    $candidates = @(
        'C:\Program Files\nodejs\node.exe',
        "$env:LOCALAPPDATA\Programs\nodejs\node.exe",
        $(if ($env:NVM_SYMLINK) { "$env:NVM_SYMLINK\node.exe" })
    ) | Where-Object { $_ -and (Test-Path $_) }
    $nodeExe = $candidates | Select-Object -First 1
}

if (-not $nodeExe) {
    Write-Host '[!] Error: Node.js (>= 24.0.0) was not found. Install Node.js 24+ from https://nodejs.org' -ForegroundColor Red
    exit 1
}

$nodeVer = (& $nodeExe -v).Trim()
$majorVer = [int]($nodeVer.TrimStart('v').Split('.')[0])
Write-Host "[OK] Runtime detected: Node $nodeVer ($nodeExe)" -ForegroundColor Green
if ($majorVer -lt 24) {
    Write-Host '[!] Warning: Node 24+ (OpenSSL 3.5+) is required for NIST ML-DSA-87 Post-Quantum signatures.' -ForegroundColor Yellow
}

# Load .env variables into process if configured
$envFile = Join-Path $projectRoot '.env'
if (Test-Path $envFile) {
    Get-Content $envFile | ForEach-Object {
        $line = $_.Trim()
        if ($line -and (-not $line.StartsWith('#')) -and $line.Contains('=')) {
            $idx = $line.IndexOf('=')
            $k = $line.Substring(0, $idx).Trim()
            $v = $line.Substring($idx + 1).Trim()
            [Environment]::SetEnvironmentVariable($k, $v, 'Process')
        }
    }
    Write-Host '[OK] Loaded enterprise .env configuration.' -ForegroundColor Green
}

# Copy local dev/bootstrap Admin key to clipboard if present
$bootstrapPath = Join-Path $projectRoot 'data\bootstrap_admin_key.txt'
if (Test-Path $bootstrapPath) {
    $keyLine = (Get-Content $bootstrapPath | Select-Object -Last 1).Trim()
    if ($keyLine -match '^nexus_') {
        Set-Clipboard -Value $keyLine
        Write-Host '[OK] Bootstrap Admin API Key copied to clipboard (press Ctrl+V in Sign In modal).' -ForegroundColor Yellow
    }
} elseif ($env:ZK_ADMIN_API_KEY) {
    Write-Host '[OK] Enterprise Vault mode active (.env keys synced; sign in with provisioned ADMIN key).' -ForegroundColor Green
}

$port = if ($env:PORT) { $env:PORT } else { '4000' }
$statusUrl = "http://127.0.0.1:$port/api/status"
$dashboardUrl = "http://localhost:$port/"

# Avoid EADDRINUSE if node is already running; simply open browser
$alreadyUp = $false
try {
    $resp = Invoke-WebRequest -Uri $statusUrl -UseBasicParsing -TimeoutSec 2
    if ($resp.StatusCode -eq 200) { $alreadyUp = $true }
} catch {}

if ($alreadyUp) {
    Write-Host "[OK] NexusThreatNet Node is already running on $dashboardUrl" -ForegroundColor Green
    Start-Process $dashboardUrl
    exit 0
}

Write-Host '[*] Starting NexusThreatNet Node & P2P Engine (browser will open once healthy)...' -ForegroundColor Cyan

# Wait in background for HTTP 200 before opening browser so user never sees ERR_CONNECTION_REFUSED
$openJob = Start-Job -ScriptBlock {
    param($checkUrl, $uiUrl)
    for ($i = 0; $i -lt 60; $i++) {
        try {
            $r = Invoke-WebRequest -Uri $checkUrl -UseBasicParsing -TimeoutSec 1
            if ($r.StatusCode -eq 200) {
                Start-Process $uiUrl
                break
            }
        } catch {}
        Start-Sleep -Milliseconds 500
    }
} -ArgumentList $statusUrl, $dashboardUrl

try {
    & $nodeExe 'node/threat_node.js'
    $code = $LASTEXITCODE
    if ($code -ne 0) {
        Write-Host "[!] NexusThreatNet exited with code $code" -ForegroundColor Red
        exit $code
    }
} finally {
    if ($openJob) {
        Stop-Job -Job $openJob -ErrorAction SilentlyContinue | Out-Null
        Remove-Job -Job $openJob -ErrorAction SilentlyContinue | Out-Null
    }
}
