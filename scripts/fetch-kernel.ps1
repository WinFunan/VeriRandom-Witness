param(
    [string]$Repository = 'https://github.com/WinFunan/VeriRandom.git',
    [string]$Commit
)

$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$lockPath = Join-Path $root 'kernel.lock.json'
$lock = Get-Content $lockPath -Raw | ConvertFrom-Json

if (-not $Commit) {
    $Commit = $lock.commit
}

$depsRoot = Join-Path $root '.deps'
$checkout = Join-Path $depsRoot 'verirandom'
New-Item -ItemType Directory -Force -Path $depsRoot | Out-Null

if (-not (Test-Path (Join-Path $checkout '.git'))) {
    if (Test-Path $checkout) {
        Remove-Item $checkout -Recurse -Force
    }

    git clone --filter=blob:none --no-checkout $Repository $checkout
    if ($LASTEXITCODE -ne 0) {
        if (Test-Path $checkout) {
            Remove-Item $checkout -Recurse -Force
        }
        throw "git clone failed with exit code $LASTEXITCODE"
    }
}

git -C $checkout sparse-checkout init --cone
if ($LASTEXITCODE -ne 0) { throw "git sparse-checkout init failed with exit code $LASTEXITCODE" }

git -C $checkout sparse-checkout set `
    SecRandom.Core/Models/Verification `
    SecRandom.Core/Services/Verification `
    SecRandom.Shared/Models/Verification
if ($LASTEXITCODE -ne 0) { throw "git sparse-checkout set failed with exit code $LASTEXITCODE" }

git -C $checkout fetch --depth 1 origin $Commit
if ($LASTEXITCODE -ne 0) { throw "git fetch failed with exit code $LASTEXITCODE" }

git -C $checkout checkout --force $Commit
if ($LASTEXITCODE -ne 0) { throw "git checkout failed with exit code $LASTEXITCODE" }

$head = (& git -C $checkout rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0 -or $head -ne $Commit) {
    throw "VeriRandom kernel checkout mismatch: expected $Commit, found $head"
}

Write-Host "VeriRandom kernel checked out at $Commit"
