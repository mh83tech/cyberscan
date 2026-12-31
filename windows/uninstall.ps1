# CyberScan for Windows 11 - uninstaller.
# Removes the scheduled task and Desktop shortcut, offers to undo Shield
# changes first, then removes %USERPROFILE%\CyberScan and its state folder.
$ErrorActionPreference = 'Continue'
$dst = Join-Path $env:USERPROFILE 'CyberScan'
$state = Join-Path $env:LOCALAPPDATA 'CyberScan'
$cmd = Join-Path $dst 'CyberScan.cmd'
if (Test-Path $cmd) {
    & $cmd watch off
    $answer = Read-Host 'Undo Shield changes (telemetry switches, tracker blocking, firewall) before removing? [y/N]'
    if ($answer -match '^(y|yes)$') { & $cmd undo --yes }
}
Remove-Item (Join-Path ([Environment]::GetFolderPath('Desktop')) 'CyberScan.lnk') -ErrorAction SilentlyContinue
Remove-Item $dst -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item $state -Recurse -Force -ErrorAction SilentlyContinue
Write-Host 'CyberScan removed.'
