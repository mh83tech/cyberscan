# CyberScan for Windows 11 - optional installer.
# Copies this folder to %USERPROFILE%\CyberScan and adds a Desktop shortcut.
# Changes nothing else: no admin rights, no scheduled task, no Shield.
$ErrorActionPreference = 'Stop'
$src = Split-Path -Parent $MyInvocation.MyCommand.Path
$dst = Join-Path $env:USERPROFILE 'CyberScan'
if ((Resolve-Path $src).Path -ne $dst) {
    New-Item -ItemType Directory -Force -Path $dst | Out-Null
    Copy-Item -Path (Join-Path $src '*') -Destination $dst -Recurse -Force
}
$shortcut = Join-Path ([Environment]::GetFolderPath('Desktop')) 'CyberScan.lnk'
$shell = New-Object -ComObject WScript.Shell
$link = $shell.CreateShortcut($shortcut)
$link.TargetPath = Join-Path $dst 'CyberScan.cmd'
$link.WorkingDirectory = $dst
$link.Description = 'CyberScan - see what your apps are hiding'
$link.Save()
Write-Host "Installed to $dst"
Write-Host "Double-click the CyberScan shortcut on your Desktop to scan (read-only)."
Write-Host "Shield is separate and always asks first: $dst\CyberScan-Shield.cmd"
