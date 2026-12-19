param(
    [string]$Domain = 'localhost',
    [string]$OrgName = 'Primary Enterprise SOC',
    [string]$OrgId = '101',
    [switch]$RotateKeys,
    [switch]$RunAudit
)

$ErrorActionPreference = 'Stop'
$rootDir = $PSScriptRoot
Set-Location $rootDir

Write-Host '===============================================================' -ForegroundColor DarkYellow
Write-Host '   NexusThreatNet 1-Command Turnkey Enterprise Deployment         ' -ForegroundColor Yellow
Write-Host '===============================================================' -ForegroundColor DarkYellow

$nodeCmd = Get-Command node -ErrorAction SilentlyContinue
if (-not $nodeCmd) {
    Write-Host '[!] Node.js 24+ is required for host setup. Install from https://nodejs.org' -ForegroundColor Red
    exit 1
}

$setupArgs = @('scripts/enterprise_setup.js', '--domain', $Domain, '--org', $OrgName, '--org-id', $OrgId)
if ($RotateKeys) { $setupArgs += '--rotate' }

& $nodeCmd.Source @setupArgs
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

if ($RunAudit) {
    Write-Host '[*] Running pre-flight 11-suite cryptographic & security audit...' -ForegroundColor Cyan
    & $nodeCmd.Source 'scripts/run_full_system_audit.js'
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

$dockerCmd = Get-Command docker -ErrorAction SilentlyContinue
if ($dockerCmd) {
    Write-Host '[*] Starting Auto-HTTPS Enterprise Docker Cluster...' -ForegroundColor Cyan
    & $dockerCmd.Source compose --env-file .env -f docker/docker-compose.yml up -d --build
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    Write-Host "[OK] HTTPS SOC Command Center live at https://$Domain/" -ForegroundColor Green
} else {
    Write-Host '[OK] Vault & .env hardened cleanly (Docker not detected; starting local bare-metal mode is ready via Start_NexusThreatNet.bat or npm start).' -ForegroundColor Green
}
