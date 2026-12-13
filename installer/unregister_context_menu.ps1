# Removes the UnveilZip submenu and the legacy direct "Unveil with UnveilZip" verb.
foreach ($root in @("HKCU:\Software\Classes\*\shell\UnveilZip", "HKCU:\Software\Classes\Directory\shell\UnveilZip")) {
    if (Test-Path $root) {
        Remove-Item -Path $root -Recurse -Force
    }
}
Write-Host "Removed UnveilZip from Windows Explorer context menu."
