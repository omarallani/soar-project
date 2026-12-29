# Looks for secrets in the files Git tracks, in what is staged, and in the whole history.
# Run from the project root before every push:
#   powershell -ExecutionPolicy Bypass -File .\scripts\check-secrets.ps1
# Prints where a secret is, never its value.
$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
$bad = 0
function Fail([string]$m) { Write-Host "FOUND: $m" -ForegroundColor Red; $script:bad++ }

# 1. Files that must never be tracked, now or in any commit
$names = @(git ls-files) + @(git log --all --name-only --pretty=format:) | Sort-Object -Unique
foreach ($n in $names) {
    if ($n -match '(^|/)\.env($|\.(?!example$))' -or $n -match '^local/' -or $n -match '/generated/' -or $n -match '\.(pem|key|p12|jks)$') { Fail "file $n" }
}

# 2. Known secret values (.env) and recognisable patterns
$patterns = [ordered]@{
    'private key'         = '-----BEGIN [A-Z ]*PRIVATE KEY-----'
    'lab password'        = 'Lab-9[0-9a-f]{24}'
    'Tracecat webhook'    = 'webhooks/wf_[A-Za-z0-9]+/[0-9a-f]{64}'
    'bearer token'        = 'Bearer [A-Za-z0-9+/_.-]{24,}'
}
if (Test-Path .env) {
    foreach ($line in Get-Content .env) {
        if ($line -match '^\s*([A-Z0-9_]+)\s*=\s*["'']?([^"''\s]{12,})') { $patterns["value of $($Matches[1])"] = [regex]::Escape($Matches[2]) }
    }
} else { Write-Host 'Note: no .env here, so its values are not searched.' }

$sources = [ordered]@{
    'the Git history' = (@(git log --all -p --no-color) -join "`n")
    'the staged files' = (@(git diff --cached --no-color) -join "`n")
    'the working files' = (@(git diff --no-color) -join "`n")
}
foreach ($s in $sources.Keys) {
    foreach ($p in $patterns.Keys) {
        if ([regex]::IsMatch($sources[$s], $patterns[$p])) { Fail "$p in $s" }
    }
}

if ($bad) { Write-Host "$bad problem(s). Do not push." -ForegroundColor Red; exit 1 }
Write-Host 'PASS: no secret found. Screenshots are not read: check them yourself.' -ForegroundColor Green
