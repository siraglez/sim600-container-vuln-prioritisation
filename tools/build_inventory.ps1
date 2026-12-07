$ErrorActionPreference = "Stop"

# Validate and pull the fixed, digest-pinned inventory. This script deliberately
# does not resolve mutable tags or rewrite digests: images.csv is the experiment
# inventory and must remain stable after the sampling decision.
$csv = "data\images.csv"
if (-not (Test-Path $csv)) { throw "Inventory not found: $csv" }
$items = Import-Csv $csv
if ($items.Count -ne 30) { throw "Expected 30 inventory rows; found $($items.Count). Review data/images.csv before continuing." }
if (($items.image | Sort-Object -Unique).Count -ne $items.Count) { throw "Duplicate image names found in data/images.csv" }

foreach ($item in $items) {
    if ($item.digest -notmatch '^sha256:[0-9a-f]{64}$') {
        throw "Invalid digest for $($item.image): $($item.digest)"
    }
    $reference = "docker.io/library/$($item.image)@$($item.digest)"
    Write-Host "`n========== $reference ==========" -ForegroundColor Cyan
    docker pull --platform linux/amd64 $reference
    if ($LASTEXITCODE -ne 0) { throw "Pull failed: $reference" }
    $architecture = docker image inspect $reference --format '{{.Os}}/{{.Architecture}}'
    if ($LASTEXITCODE -ne 0 -or $architecture.Trim() -ne "linux/amd64") {
        throw "Architecture verification failed for $reference (got '$architecture')"
    }
    Write-Host "Verified $($item.image): $architecture" -ForegroundColor Green
}
Write-Host "`nAll $($items.Count) digest-pinned images verified." -ForegroundColor Green
