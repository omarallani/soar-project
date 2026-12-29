# Downloads Ubuntu Server 24.04 LTS, verifies it, and creates the "soar-lab" VirtualBox VM.
# Run from the project root in a normal (non-administrator) PowerShell window:
#   powershell -ExecutionPolicy Bypass -File .\scripts\01-create-vm.ps1
# Safe to run again: an interrupted download resumes and an existing VM is never modified.

param(
    [string]$VmName = 'soar-lab',
    [int]$MemoryMB = 14336,
    [int]$Cpus = 8,
    [int]$DiskMB = 102400,
    [string]$IsoDir = (Join-Path $env:USERPROFILE 'Downloads'),
    [string]$VBoxManage = 'C:\Program Files\Oracle\VirtualBox\VBoxManage.exe'
)
$ErrorActionPreference = 'Stop'

function Invoke-VBox {
    & $VBoxManage @args
    if ($LASTEXITCODE -ne 0) { throw "VBoxManage $($args[0]) failed (exit code $LASTEXITCODE)" }
}
function Test-Iso([string]$Path, [string]$Sha256) {
    (Test-Path $Path) -and ((Get-FileHash $Path -Algorithm SHA256).Hash -eq $Sha256)
}

if (-not (Test-Path $VBoxManage)) { throw "VBoxManage not found at $VBoxManage. Pass the right path with -VBoxManage." }
Write-Host "VirtualBox $(& $VBoxManage --version)"

if ((& $VBoxManage list vms) -match ('^"' + [regex]::Escape($VmName) + '"')) {
    Write-Host "The VM '$VmName' already exists. Nothing was changed."
    exit 0
}

# 1. Find the current 24.04 server image and its official checksum
$base = 'https://releases.ubuntu.com/24.04'
$sums = (& curl.exe -fsSL "$base/SHA256SUMS") -join "`n"
if ($LASTEXITCODE -ne 0) { throw 'Could not reach releases.ubuntu.com' }
$found = [regex]::Matches($sums, '([0-9a-f]{64}) [ *](ubuntu-([0-9.]+)-live-server-amd64\.iso)')
if ($found.Count -eq 0) { throw 'No server image listed in SHA256SUMS' }
$pick = $found | Sort-Object { [version]$_.Groups[3].Value } | Select-Object -Last 1
$sha = $pick.Groups[1].Value
$name = $pick.Groups[2].Value
$iso = Join-Path $IsoDir $name

# 2. Download (resumable) and verify
if (Test-Iso $iso $sha) {
    Write-Host "$name is already downloaded and valid."
} else {
    Write-Host "Downloading $name (about 4 GB) to $IsoDir"
    & curl.exe -fL -C - --retry 5 -o $iso "$base/$name"
    if ($LASTEXITCODE -ne 0) { throw 'Download interrupted. Run this script again to resume it.' }
    Write-Host 'Verifying the checksum...'
    if (-not (Test-Iso $iso $sha)) { throw "Checksum mismatch. Delete $iso and run this script again." }
}

# 3. Create the VM
$machineLine = & $VBoxManage list systemproperties | Where-Object { $_ -match '^Default machine folder:\s*(.+)$' }
$folder = Join-Path ($machineLine -replace '^Default machine folder:\s*', '').Trim() $VmName
$disk = Join-Path $folder "$VmName.vdi"

Invoke-VBox createvm --name $VmName --ostype Ubuntu_64 --register
try {
    Invoke-VBox modifyvm $VmName --memory $MemoryMB --cpus $Cpus --ioapic on --graphicscontroller vmsvga --vram 16 --nic1 nat --boot1 disk --boot2 dvd --boot3 none --boot4 none
    Invoke-VBox createmedium disk --filename $disk --size $DiskMB --variant Standard
    Invoke-VBox storagectl $VmName --name SATA --add sata --controller IntelAhci --portcount 2
    Invoke-VBox storageattach $VmName --storagectl SATA --port 0 --device 0 --type hdd --medium $disk --nonrotational on

    # 4. Reach the VM from this laptop only (127.0.0.1)
    $forwards = [ordered]@{
        ssh = '2222:22'; wazuh = '8443:443'; n8n = '5678:5678'
        thehive = '9000:9000'; cortex = '9001:9001'; tracecat = '8080:80'
    }
    foreach ($k in $forwards.Keys) {
        $h, $g = $forwards[$k] -split ':'
        Invoke-VBox modifyvm $VmName --natpf1 "$k,tcp,127.0.0.1,$h,,$g"
    }
    # Attached last, so a failed run can be cleaned up without touching the image
    Invoke-VBox storageattach $VmName --storagectl SATA --port 1 --device 0 --type dvddrive --medium $iso
} catch {
    Write-Warning 'VM creation failed. Removing the incomplete VM created by this run.'
    & $VBoxManage unregistervm $VmName --delete
    throw
}

# Lets the VM reach Ollama on Windows at 10.0.2.2:11434
& $VBoxManage modifyvm $VmName --nat-localhostreachable1 on
if ($LASTEXITCODE -ne 0) { Write-Warning 'Could not enable access from the VM to Windows. Workflow 3 needs it to reach Ollama; the VM itself is fine.' }

Write-Host ''
Write-Host "Done. The VM '$VmName' is ready: $MemoryMB MB RAM, $Cpus CPUs, disk grows up to $([math]::Round($DiskMB / 1024)) GB."
