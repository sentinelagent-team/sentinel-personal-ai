param(
    [string]$SentinelRepo = (Resolve-Path (Join-Path $PSScriptRoot "..\..\sentinelagent")).Path,
    [int]$SentinelPort = 8765,
    [switch]$ProvisionMissing = $true
)

$ErrorActionPreference = "Stop"
$PersonalAiRepo = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$SentinelPython = Join-Path $SentinelRepo ".venv\Scripts\python.exe"
$PersonalAiPython = Join-Path $PersonalAiRepo ".venv\Scripts\python.exe"

if (-not (Test-Path $SentinelPython)) {
    throw "SentinelAgent virtual environment Python not found at $SentinelPython"
}
if (-not (Test-Path $PersonalAiPython)) {
    throw "Personal AI virtual environment Python not found at $PersonalAiPython"
}

$env:NO_PROXY = "127.0.0.1,localhost"
$env:no_proxy = "127.0.0.1,localhost"

Write-Host "[1/4] Validating and aligning local integration configuration..." -ForegroundColor Cyan
Push-Location $PersonalAiRepo
try {
    $setupArgs = @("-m", "personal_ai.config.local_setup", "--personal-ai-dir", $PersonalAiRepo, "--sentinel-dir", $SentinelRepo, "--validate")
    if ($ProvisionMissing) {
        $setupArgs += @("--provision-missing", "--ensure-live-mode")
    }
    & $PersonalAiPython @setupArgs
    if ($LASTEXITCODE -ne 0) {
        throw "Local configuration validation failed. Fix the reported issues above before starting."
    }
} finally {
    Pop-Location
}

Write-Host "[2/4] Validating SentinelAgent .env startup configuration..." -ForegroundColor Cyan
Push-Location $SentinelRepo
try {
    & $SentinelPython (Join-Path $SentinelRepo "scripts\run_audited_runtime.py") --check-env
    if ($LASTEXITCODE -ne 0) {
        throw "SentinelAgent configuration check failed."
    }
} finally {
    Pop-Location
}

$saProc = $null
try {
    Write-Host "[3/4] Starting SentinelAgent on http://127.0.0.1:$SentinelPort ..." -ForegroundColor Cyan
    $saStateDir = Join-Path $SentinelRepo ".sentinel-state"
    $saLogOut = Join-Path $saStateDir "sentinelagent-stdout.log"
    $saLogErr = Join-Path $saStateDir "sentinelagent-stderr.log"
    New-Item -ItemType Directory -Force -Path $saStateDir | Out-Null

    $saArgs = @(
        (Join-Path $SentinelRepo "scripts\run_audited_runtime.py"),
        "--host", "127.0.0.1",
        "--port", "$SentinelPort",
        "--state-dir", $saStateDir,
        "--config", (Join-Path $SentinelRepo "config\personal-ai-agents.example.json"),
        "--no-coordination-db",
        "--batch-size", "1"
    )
    $saProc = Start-Process -FilePath $SentinelPython -ArgumentList $saArgs -WorkingDirectory $SentinelRepo -RedirectStandardOutput $saLogOut -RedirectStandardError $saLogErr -PassThru -WindowStyle Hidden

    # Read API token inside memory strictly for the authenticated readiness probe; never print it.
    $probePy = @'
import json, sys, time
from pathlib import Path
import httpx

sa_env = {}
for line in Path(sys.argv[1]).read_text(encoding="utf-8", errors="replace").splitlines():
    s = line.strip()
    if s and not s.startswith("#") and "=" in s:
        k, v = s.split("=", 1)
        sa_env[k.strip()] = v.strip().strip('"').strip("'")

tok = sa_env.get("SENTINEL_API_TOKEN", "")
base = f"http://127.0.0.1:{sys.argv[2]}"
deadline = time.monotonic() + 20.0
hc = httpx.Client(trust_env=False, timeout=1.5)
try:
    while time.monotonic() < deadline:
        try:
            rh = hc.get(f"{base}/health")
            if rh.status_code == 200 and rh.json().get("status") == "ok":
                rc = hc.get(f"{base}/api/v1/security/capabilities", headers={"Authorization": f"Bearer {tok}"})
                if rc.status_code == 200:
                    caps = rc.json()
                    if caps.get("supports_v1_actions") and caps.get("enforcement_ready"):
                        print("SentinelAgent ready: health=200 capabilities=200 enforcement_ready=true")
                        sys.exit(0)
                else:
                    print(f"Capabilities returned HTTP {rc.status_code}", file=sys.stderr)
        except Exception:
            pass
        time.sleep(0.25)
finally:
    hc.close()
print("Timed out waiting for authenticated SentinelAgent readiness.", file=sys.stderr)
sys.exit(1)
'@

    $readyOk = $false
    $probeInput = $probePy
    $null = $probeInput | & $PersonalAiPython - (Join-Path $SentinelRepo ".env") "$SentinelPort"
    if ($LASTEXITCODE -eq 0) {
        $readyOk = $true
    }
    if (-not $readyOk -or $saProc.HasExited) {
        throw "SentinelAgent failed authenticated readiness check. Check $saLogErr"
    }

    Write-Host "[4/4] Starting Sentinel Personal AI (Dashboard + Telegram Bot)..." -ForegroundColor Green
    Push-Location $PersonalAiRepo
    try {
        & $PersonalAiPython -m personal_ai.main
    } finally {
        Pop-Location
    }
} finally {
    if ($null -ne $saProc -and -not $saProc.HasExited) {
        Write-Host "Stopping SentinelAgent cleanly..." -ForegroundColor Yellow
        Stop-Process -Id $saProc.Id -ErrorAction SilentlyContinue
    }
}
