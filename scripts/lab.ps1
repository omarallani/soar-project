# Copies the project into the soar-lab VM and runs lab.sh there.
#   powershell -ExecutionPolicy Bypass -File .\scripts\lab.ps1 up wazuh
# The output is also saved to local\last-run.log (ignored by Git).
# The first run creates an SSH key in local\ssh, so it asks for the VM password once.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$local = Join-Path $root 'local'
$sshDir = Join-Path $local 'ssh'
$key = Join-Path $sshDir 'soar_lab'
$target = 'soar@127.0.0.1'
$tar = Join-Path $env:SystemRoot 'System32\tar.exe'
New-Item -ItemType Directory -Force -Path $sshDir | Out-Null

foreach ($a in $args) {
    if ($a -notmatch '^[A-Za-z0-9._:/=-]+$') { throw "Unsupported character in argument: $a" }
}

if (-not (Test-Path "$key.ok")) {
    if (-not (Test-Path $key)) {
        cmd /c "ssh-keygen -q -t ed25519 -N `"`" -C soar-lab -f `"$key`""
        if ($LASTEXITCODE -ne 0) { throw 'ssh-keygen failed' }
    }
    $pub = (Get-Content "$key.pub").Trim()
    Write-Host 'Enter the password of the "soar" user in the VM (only this once):'
    ssh -p 2222 $target "umask 077; mkdir -p ~/.ssh; echo '$pub' >> ~/.ssh/authorized_keys"
    if ($LASTEXITCODE -ne 0) { throw 'Could not reach the VM. Is soar-lab running and at the login prompt?' }
    New-Item -ItemType File -Path "$key.ok" | Out-Null
}
$ssh = @('-i', $key, '-o', 'IdentitiesOnly=yes')

$bundle = Join-Path $local 'bundle.tgz'
& $tar -czf $bundle --exclude ./local --exclude ./.git -C $root .
if ($LASTEXITCODE -ne 0) { throw 'Could not pack the project' }
scp -q -P 2222 @ssh $bundle "${target}:soar-bundle.tgz"
if ($LASTEXITCODE -ne 0) { throw 'Could not copy the project to the VM' }
Remove-Item $bundle

$prepare = "mkdir -p ~/soar-project && cd ~/soar-project && tar -xzf ~/soar-bundle.tgz --no-same-permissions" +
    " && rm ~/soar-bundle.tgz && tr -d '\r' < scripts/vm-prepare.sh | bash"

if ($args[0] -eq 'pull-evidence') {
    # Copy the trace files the scenarios wrote in the VM back into this folder
    $dest = Join-Path $root 'evidence'
    New-Item -ItemType Directory -Force -Path $dest | Out-Null
    # Only the scenario trace folders, never the screenshots (those live on this PC)
    ssh -p 2222 @ssh $target "cd ~/soar-project && find evidence -mindepth 1 -maxdepth 1 -type d -name 'scenario-*' -print0 | tar --null -czf ~/evidence.tgz --files-from=- 2>/dev/null; echo done"
    scp -q -P 2222 @ssh "${target}:evidence.tgz" (Join-Path $local 'evidence.tgz')
    & $tar -xzf (Join-Path $local 'evidence.tgz') -C $root
    Remove-Item (Join-Path $local 'evidence.tgz')
    Write-Host "Evidence copied into evidence\"
    exit 0
}
if ($args[0] -eq 'passwords') {
    ssh -p 2222 @ssh $target "$prepare && bash lab.sh passwords"
    exit $LASTEXITCODE
}
ssh -t -p 2222 @ssh $target "$prepare && script -qefc 'bash lab.sh $args' ~/last-run.log"
$code = $LASTEXITCODE
scp -q -P 2222 @ssh "${target}:last-run.log" (Join-Path $local 'last-run.log')
Write-Host ''
if ($code -eq 0) { Write-Host 'OK: finished without errors.' } else { Write-Host "FAILED (exit code $code). The output is in local\last-run.log" }
exit $code
