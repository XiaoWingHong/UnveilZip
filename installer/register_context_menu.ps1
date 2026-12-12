param(
    [string]$ExePath = (Join-Path (Split-Path -Parent $PSScriptRoot) "UnveilZip.exe")
)

$resolved = (Resolve-Path -LiteralPath $ExePath -ErrorAction Stop).Path
$cmd = "`"$resolved`" `"%1`""

foreach ($root in @("HKCU:\Software\Classes\*\shell\UnveilZip", "HKCU:\Software\Classes\Directory\shell\UnveilZip")) {
    New-Item -Path "$root\command" -Force | Out-Null
    Set-ItemProperty -Path $root -Name "(Default)" -Value "Unveil with UnveilZip"
    Set-ItemProperty -Path $root -Name "Icon" -Value "`"$resolved`",0"
    Set-ItemProperty -Path "$root\command" -Name "(Default)" -Value $cmd
}

Write-Host "Registered Windows Explorer context menu for: $resolved"
