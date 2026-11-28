# SPDX-License-Identifier: AGPL-3.0-or-later
# PodMesh MeshFS v2.5.4 — Turnkey Native Windows Storage Node Installer (`meshfs.exe` + `meshfs-s3.exe`)
# Installs userland/service storage daemons on 1..N Windows 11 / Windows Server workstations with zero VM/WSL2 overhead.

param(
    [string]$SourceDir = $PSScriptRoot,
    [string]$InstallDir = "C:\Program Files\PodMesh",
    [string]$DataDir = "C:\ProgramData\MeshFS",
    [int]$MeshPort = 7443,
    [int]$S3Port = 9000,
    [string]$Peers = "",
    [string]$DriveLetter = "Z:"
)

$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
New-Item -ItemType Directory -Force -Path "$DataDir\chunks" | Out-Null
New-Item -ItemType Directory -Force -Path "$DataDir\s3" | Out-Null

# Stage compiled native Win32 binaries if present in $SourceDir
foreach ($bin in @("meshfs.exe", "meshfs-s3.exe", "podmesh-iscsi.exe")) {
    $srcBin = Join-Path $SourceDir $bin
    $dstBin = Join-Path $InstallDir $bin
    if ((Test-Path $srcBin) -and ($srcBin -ne $dstBin)) {
        Copy-Item -Force -Path $srcBin -Destination $dstBin
    }
}

Write-Host "[PodMesh] Configuring MeshFS v2.5.4 native Windows node in $DataDir ..."

# Configure Private/Domain Windows Defender Firewall rules (restricted off Public Wi-Fi)
New-NetFirewallRule -DisplayName "PodMesh MeshFS Node ($MeshPort)" -Direction Inbound -Action Allow -Protocol TCP -LocalPort $MeshPort -Profile Domain,Private -ErrorAction SilentlyContinue | Out-Null
New-NetFirewallRule -DisplayName "PodMesh MeshFS-S3 ($S3Port)" -Direction Inbound -Action Allow -Protocol TCP -LocalPort $S3Port -Profile Domain,Private -ErrorAction SilentlyContinue | Out-Null

# Register & start native Windows Scheduled Task for meshfs.exe (:7443)
$meshArgs = "daemon --port $MeshPort --data-dir `"$DataDir`""
$actionMesh = New-ScheduledTaskAction -Execute "$InstallDir\meshfs.exe" -Argument $meshArgs
$triggerBoot = New-ScheduledTaskTrigger -AtStartup
Register-ScheduledTask -TaskName "PodMesh-MeshFS-Node" -Action $actionMesh -Trigger $triggerBoot -User "SYSTEM" -Force | Out-Null
Start-ScheduledTask -TaskName "PodMesh-MeshFS-Node"

# Register & start native Windows Scheduled Task for meshfs-s3.exe (:9000)
$s3Args = "--cas-dir `"$DataDir`" --s3-dir `"$DataDir\s3`" daemon --bind 0.0.0.0:$S3Port"
if ($Peers -ne "") {
    $s3Args = "--cas-dir `"$DataDir`" --s3-dir `"$DataDir\s3`" --peers `"$Peers`" daemon --bind 0.0.0.0:$S3Port"
}
$actionS3 = New-ScheduledTaskAction -Execute "$InstallDir\meshfs-s3.exe" -Argument $s3Args
Register-ScheduledTask -TaskName "PodMesh-MeshFS-S3" -Action $actionS3 -Trigger $triggerBoot -User "SYSTEM" -Force | Out-Null
Start-ScheduledTask -TaskName "PodMesh-MeshFS-S3"

Write-Host "[PodMesh] Windows storage node active. Local WinFsp mount target: http://127.0.0.1:$S3Port ($DriveLetter)"
