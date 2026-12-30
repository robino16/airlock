# Scans a locally built Docker image with Trivy, like the scheduled scan. Not part of RunChecks.ps1.
# Usage: RunTrivyScan.ps1 [-Image app:scan] [-Build]
# Needs Docker. Trivy is pinned by digest and reads a saved archive, never the Docker socket.
param(
    [string] $Image = 'app:scan',
    [switch] $Build
)

$Trivy = 'aquasec/trivy:<VERSION>@sha256:<DIGEST>'

$Root = git -C $PSScriptRoot rev-parse --show-toplevel
if ($LASTEXITCODE -ne 0) { exit 1 }
$Scan = Join-Path ([System.IO.Path]::GetTempPath()) "trivy-$([guid]::NewGuid().ToString('N'))"
New-Item -ItemType Directory $Scan | Out-Null
try {
    if ($Build) {
        docker build --tag $Image $Root
        if ($LASTEXITCODE -ne 0) { exit 1 }
    }
    $Ignore = Join-Path $Root '.trivyignore'
    if (Test-Path $Ignore) { Copy-Item $Ignore $Scan } else { New-Item -ItemType File (Join-Path $Scan '.trivyignore') | Out-Null }
    docker save $Image -o (Join-Path $Scan 'image.tar')
    if ($LASTEXITCODE -ne 0) { exit 1 }
    # The named volume keeps Trivy's database between runs.
    docker run --rm -v "${Scan}:/scan:ro" -v trivy-cache:/root/.cache/trivy $Trivy image --input /scan/image.tar `
        --scanners vuln,secret --ignore-unfixed --ignorefile /scan/.trivyignore --exit-code 1
    exit $LASTEXITCODE
}
finally {
    Remove-Item -Recurse -Force $Scan
}
