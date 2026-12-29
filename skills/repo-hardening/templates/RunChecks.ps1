# Quick local check before you open a pull request. The PR pipeline is the gate; this is not it.
# Usage: RunChecks.ps1 [all|backend|frontend]
# Runs only tools already installed from the lock files: no Docker, no downloads at run time.
# Formats files in place. Known malware fails; other vulnerabilities only warn.
param(
    [ValidateSet('all', 'backend', 'frontend')] [string] $Target = 'all'
)

$BackendDir = '<BACKEND_DIR>'
$FrontendDir = '<FRONTEND_DIR>'

$Root = git -C $PSScriptRoot rev-parse --show-toplevel
if ($LASTEXITCODE -ne 0) { exit 1 }
$Failed = [System.Collections.Generic.List[string]]::new()

# Prints the output and returns nothing; $script:Ok says whether the check passed.
function Check([string] $Name, [scriptblock] $Command) {
    Write-Host "`n== $Name"
    $global:LASTEXITCODE = 0
    try { & $Command | Out-Host; $script:Ok = $LASTEXITCODE -eq 0 }
    catch { Write-Host $_; $script:Ok = $false }
    if (-not $script:Ok) { $Failed.Add($Name) }
}

function Warn([string] $Name, [scriptblock] $Command) {
    Write-Host "`n== $Name (does not block)"
    $global:LASTEXITCODE = 0
    try { & $Command | Out-Host; $ok = $LASTEXITCODE -eq 0 }
    catch { Write-Host $_; $ok = $false }
    if (-not $ok) { Write-Host "WARNING: $Name" }
}

function Backend {
    Set-Location (Join-Path $Root $BackendDir) -ErrorAction Stop
    Check 'Install from uv.lock' { uv sync --locked } # fails if uv.lock is out of date
    if (-not $script:Ok) { return }
    Check 'Package conflicts' { uv pip check }
    Check 'Ruff format' { uv run --no-sync ruff format . }
    Check 'Ruff lint' { uv run --no-sync ruff check . }
    Check 'Pyright' { uv run --no-sync pyright }
    Check 'Python tests' { uv run --no-sync pytest }
    # uv audit is a preview feature.
    Warn 'Python vulnerabilities' { uv audit --preview-features audit-command --locked }
}

function Frontend {
    Set-Location (Join-Path $Root $FrontendDir) -ErrorAction Stop
    Check 'Install from bun.lock' { bun ci } # fails if bun.lock is out of date
    if (-not $script:Ok) { return }
    Check 'Format' { bun fmt }
    Check 'Lint' { bun lint }
    Check 'Types' { bun check }
    Check 'Frontend tests' { bun test }
    Check 'Build' { bun run build }
    Check 'Known malware in packages' {
        $report = (bun audit --json) -join ''
        $global:LASTEXITCODE = 0 # set by any vulnerability
        if ($report -match 'CWE-506') { throw 'Found embedded malicious code (CWE-506).' }
    }
    Warn 'Frontend vulnerabilities' { bun audit }
}

Push-Location
try {
    switch ($Target) {
        'all' { Backend; Frontend }
        'backend' { Backend }
        'frontend' { Frontend }
    }
}
finally { Pop-Location }

if ($Failed.Count) {
    Write-Host "`nFAILED:"
    $Failed | ForEach-Object { Write-Host "  - $_" }
    exit 1
}
Write-Host "`nAll checks passed."
exit 0
