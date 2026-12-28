# Runs the PR checks. The pipeline can call this script too (Windows, or PowerShell 7 on Linux and macOS).
# Usage: RunChecks.ps1 [all|backend|frontend|secrets] [-Base <commit>]
#        RunChecks.ps1 [audit|staged|image] [-Image <name>]
# With a base commit, the secret scan reads only the commits after it, else the full history.
# Known vulnerabilities in production packages fail "audit" (the scheduled scan). In the other
# checks they fail only if dependency files differ from the base commit, and warn otherwise.
# Known malware always fails, also in dev packages: it runs on your machine and in the pipeline.
param(
    [ValidateSet('all', 'backend', 'frontend', 'audit', 'secrets', 'staged', 'image')] [string] $Target = 'all',
    [string] $Image,
    [string] $Base # the PR pipeline passes the target branch
)

$BackendDir = '<BACKEND_DIR>'
$FrontendDir = '<FRONTEND_DIR>'
$GitleaksImage = 'ghcr.io/gitleaks/gitleaks:<VERSION>@sha256:<DIGEST>'
$TrivyImage = 'ghcr.io/aquasecurity/trivy:<VERSION>@sha256:<DIGEST>'

$Root = git -C $PSScriptRoot rev-parse --show-toplevel
if ($LASTEXITCODE -ne 0) { exit 1 }
$Failed = [System.Collections.Generic.List[string]]::new()

function New-TempPath { Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid()) }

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
    if ($ok) { return }
    if ($env:GITHUB_ACTIONS) { Write-Host "::warning::${Name}: see the log" }
    elseif ($env:TF_BUILD) { Write-Host "##vso[task.logissue type=warning]${Name}: see the log" }
    else { Write-Host "WARNING: $Name" }
}

# Lock files count too: an update can change only those. If git cannot compare, this blocks.
function CheckIfChanged([string] $Name, [scriptblock] $Command) {
    $from = if ($Base) { $Base } else { 'HEAD' }
    git -C $Root diff --quiet $from -- '*package.json' '*pyproject.toml' '*.lock' '*package-lock.json'
    if ($LASTEXITCODE -eq 0) { Warn $Name $Command } else { Check $Name $Command }
}

# uv audit is a preview feature. The pipelines pin uv, so it changes only when you upgrade uv.
function AuditPython([string[]] $Groups) {
    uv audit --preview-features audit-command --locked @Groups
}

# To keep pip-audit instead, use this body (a pinned dev dependency):
#   $requirements = New-TempPath
#   try {
#       uv export --quiet --locked @Groups --no-emit-project --output-file $requirements
#       if ($LASTEXITCODE -eq 0) { uv run --locked pip-audit --require-hashes --disable-pip -r $requirements }
#   }
#   finally { Remove-Item $requirements -ErrorAction SilentlyContinue }

# $Run is Check or CheckIfChanged
function AuditBackend([string] $Run) {
    Set-Location (Join-Path $Root $BackendDir) -ErrorAction Stop
    & $Run 'Python vulnerabilities, production' { AuditPython '--no-default-groups' }
    Warn 'Python vulnerabilities, with dev packages' { AuditPython @() } # default groups, dev included
}

function AuditFrontend([string] $Run) {
    Set-Location (Join-Path $Root $FrontendDir) -ErrorAction Stop
    Check 'Known malware in packages' {
        $report = (bun audit --json) -join ''
        $global:LASTEXITCODE = 0 # set by any vulnerability
        if ($report -match 'CWE-506') { throw 'Found embedded malicious code (CWE-506).' }
    }
    & $Run 'Frontend vulnerabilities, production' { bun audit --production }
    Warn 'Frontend vulnerabilities, with dev packages' { bun audit }
}

function Backend {
    Set-Location (Join-Path $Root $BackendDir) -ErrorAction Stop
    Check 'Install from uv.lock' { uv sync --locked } # fails if uv.lock is out of date
    if (-not $script:Ok) { return }
    Check 'Package conflicts' { uv pip check }
    Check 'Ruff lint' { uv run --no-sync ruff check . }
    Check 'Ruff format' { uv run --no-sync ruff format --check . }
    Check 'Pyright' { uv run --no-sync pyright }
    # From the root: bandit passes silently on a missing folder. [tool.bandit] exclude_dirs keeps .venv out.
    Check 'Bandit' { uv run --no-sync bandit --quiet -c pyproject.toml -r . }
    Check 'Python tests' { uv run --no-sync pytest }
    AuditBackend 'CheckIfChanged'
}

function Frontend {
    Set-Location (Join-Path $Root $FrontendDir) -ErrorAction Stop
    Check 'Install from bun.lock' { bun ci } # fails if bun.lock is out of date
    if (-not $script:Ok) { return }
    Check 'Lint' { bun lint }
    Check 'Format' { bun fmt --check }
    Check 'Types' { bun check }
    Check 'Frontend tests' { bun test }
    Check 'Build' { bun run build }
    AuditFrontend 'CheckIfChanged'
}

function Gitleaks {
    # In a commit hook, git may point to a temporary index inside .git.
    $index = if ($env:GIT_INDEX_FILE) { Split-Path $env:GIT_INDEX_FILE -Leaf } else { 'index' }
    docker run --rm -v "${Root}:/repo:ro" -w /repo -e "GIT_INDEX_FILE=/repo/.git/$index" `
        $GitleaksImage git --redact --verbose @args .
}

function ScanSecrets {
    Check 'Secrets' {
        if ((git -C $Root rev-parse --is-shallow-repository) -eq 'true') {
            throw 'Shallow clone: fetch the full history, or secrets in older commits are missed.'
        }
        if ($Base) {
            git -C $Root rev-parse --verify --quiet "$Base^{commit}" | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "Unknown commit: $Base" }
            Gitleaks "--log-opts=$Base..HEAD"
        }
        else { Gitleaks }
    }
}

# Quick checks for the commit hook.
# shortcut: Ruff reads the file on disk, which differs from the commit if it is only partly staged. The PR check covers that.
function Staged {
    Check 'Secrets in staged changes' { Gitleaks --pre-commit --staged }
    Set-Location (Join-Path $Root $BackendDir) -ErrorAction Stop
    $python = @(git -c core.quotePath=off diff --cached --name-only --relative --diff-filter=ACMR -- '*.py')
    if ($python) {
        Check 'Ruff lint' { uv run --no-sync ruff check --force-exclude $python }
        Check 'Ruff format' { uv run --no-sync ruff format --check --force-exclude $python }
    }
    Set-Location (Join-Path $Root $FrontendDir) -ErrorAction Stop
    Check 'Lint' { bun lint --staged }
    Check 'Format' { bun fmt --staged } # formats the files and stages them again
}

# Scans a saved archive, so that Trivy never gets access to the Docker socket.
function ScanImage {
    if (-not $Image) { throw 'Use -Image <name>.' }
    Check 'Trivy' {
        $dir = New-TempPath
        New-Item -ItemType Directory $dir | Out-Null
        try {
            $ignore = Join-Path $Root '.trivyignore'
            if (Test-Path $ignore) { Copy-Item $ignore $dir }
            else { New-Item -ItemType File (Join-Path $dir '.trivyignore') | Out-Null }
            docker save $Image -o (Join-Path $dir 'image.tar')
            if ($LASTEXITCODE -eq 0) {
                docker run --rm -v "${dir}:/scan:ro" $TrivyImage image --input /scan/image.tar `
                    --scanners vuln --ignore-unfixed --ignorefile /scan/.trivyignore --exit-code 1
            }
        }
        finally { Remove-Item $dir -Recurse -Force }
    }
}

Push-Location
try {
    switch ($Target) {
        'all' { ScanSecrets; Backend; Frontend }
        'backend' { Backend }
        'frontend' { Frontend }
        'audit' { AuditBackend 'Check'; AuditFrontend 'Check' }
        'secrets' { ScanSecrets }
        'staged' { Staged }
        'image' { ScanImage }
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
