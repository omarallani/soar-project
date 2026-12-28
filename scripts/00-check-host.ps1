# Read-only host check for the SOAR lab. It changes nothing on the machine.
# Run from the project root:
#   powershell -ExecutionPolicy Bypass -File .\scripts\00-check-host.ps1
# Output: local\host-report.txt (ignored by Git)

$ErrorActionPreference = 'Continue'
$env:WSL_UTF8 = '1'
$root = Split-Path -Parent $PSScriptRoot
$outDir = Join-Path $root 'local'
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
$report = Join-Path $outDir 'host-report.txt'
$lines = New-Object System.Collections.Generic.List[string]

function Add-Section {
    param([string]$Title, [scriptblock]$Body, [int]$TimeoutSec = 30)
    Write-Host "Checking: $Title"
    $lines.Add("=== $Title ===")
    # A separate job lets us give up on commands that hang (docker, wsl).
    $job = Start-Job -ScriptBlock $Body
    if (Wait-Job $job -Timeout $TimeoutSec) {
        $text = (Receive-Job $job 2>&1 | Out-String -Width 200).Trim()
        if (-not $text) { $text = '(no output)' }
        $lines.Add($text)
    } else {
        Stop-Job $job
        $lines.Add("TIMEOUT after $TimeoutSec seconds")
    }
    Remove-Job $job -Force
    $lines.Add('')
}

Add-Section 'Windows' {
    Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, BuildNumber, OSArchitecture | Format-List
}
Add-Section 'Hardware' {
    $c = Get-CimInstance Win32_ComputerSystem
    $o = Get-CimInstance Win32_OperatingSystem
    $p = Get-CimInstance Win32_Processor | Select-Object -First 1
    "CPU: $($p.Name)"
    "Logical processors: $($c.NumberOfLogicalProcessors)"
    "RAM total GB: $([math]::Round($c.TotalPhysicalMemory / 1GB, 1))"
    "RAM free GB: $([math]::Round($o.FreePhysicalMemory / 1MB, 1))"
    "Hypervisor running: $($c.HypervisorPresent)"
    "Virtualization enabled in BIOS (blank or False is normal if hypervisor is running): $($p.VirtualizationFirmwareEnabled)"
    Get-CimInstance Win32_VideoController | ForEach-Object { "GPU: $($_.Name)" }
    Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object {
        "Disk $($_.DeviceID) free GB: $([math]::Round($_.FreeSpace / 1GB)) of $([math]::Round($_.Size / 1GB))"
    }
}
Add-Section 'Windows features (1 = enabled, 2 = disabled, 3 = absent)' {
    Get-CimInstance Win32_OptionalFeature |
        Where-Object { $_.Name -in 'Microsoft-Windows-Subsystem-Linux', 'VirtualMachinePlatform', 'HypervisorPlatform', 'Microsoft-Hyper-V-All' } |
        Select-Object Name, InstallState | Format-Table -AutoSize
} 60
Add-Section 'Services' {
    Get-Service -Name 'WSLService', 'LxssManager', 'vmcompute', 'hns', 'com.docker.service' -ErrorAction SilentlyContinue |
        Select-Object Name, Status, StartType | Format-Table -AutoSize
}
Add-Section 'WSL status' { wsl.exe --status 2>&1; "exit code: $LASTEXITCODE" }
Add-Section 'WSL version' { wsl.exe --version 2>&1; "exit code: $LASTEXITCODE" }
Add-Section 'WSL distributions' { wsl.exe --list --verbose 2>&1; "exit code: $LASTEXITCODE" }
Add-Section '.wslconfig' {
    $f = Join-Path $env:USERPROFILE '.wslconfig'
    if (Test-Path $f) { Get-Content $f } else { 'not present' }
}
Add-Section 'Docker client' { docker --version 2>&1; docker compose version 2>&1; docker context ls 2>&1 }
Add-Section 'Docker engine' {
    docker info --format 'Server {{.ServerVersion}} | OS {{.OperatingSystem}} | CPUs {{.NCPU}} | Memory bytes {{.MemTotal}}' 2>&1
    "exit code: $LASTEXITCODE"
} 45
Add-Section 'Docker containers' { docker ps -a --format 'table {{.Names}}\t{{.Image}}\t{{.Status}}' 2>&1 } 45
Add-Section 'Docker images' { docker images --format 'table {{.Repository}}\t{{.Tag}}\t{{.Size}}' 2>&1 } 45
Add-Section 'Ollama' { ollama --version 2>&1; ollama list 2>&1 }
Add-Section 'Git' { git --version 2>&1 }
Add-Section 'Ports already in use' {
    $ports = 80, 443, 1514, 1515, 3001, 3443, 5001, 5601, 5678, 8080, 9000, 9001, 9200, 11434, 55000
    $used = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object { $_.LocalPort -in $ports }
    if (-not $used) { 'none of the lab ports are in use' }
    $used | Sort-Object LocalPort -Unique | ForEach-Object {
        "$($_.LocalPort) -> $((Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName)"
    }
}

[System.IO.File]::WriteAllLines($report, $lines)
Write-Host ''
Write-Host "Done. Report saved to $report"
