param(
    [string]$ExePath = (Join-Path (Split-Path -Parent $PSScriptRoot) "UnveilZip.exe")
)

$resolved = (Resolve-Path -LiteralPath $ExePath -ErrorAction Stop).Path
$icon = "`"$resolved`",0"
$items = @(
    @{ Name = "1_here"; Label = "Extract Here"; Action = "extract-here" },
    @{ Name = "2_to"; Label = 'Extract to "*\"'; Action = "extract-to-folder" },
    @{ Name = "3_files"; Label = "Extract files..."; Action = "extract-files" }
)

foreach ($root in @("HKCU:\Software\Classes\*\shell\UnveilZip", "HKCU:\Software\Classes\Directory\shell\UnveilZip")) {
    # Drop the legacy direct "Unveil with UnveilZip" verb, including its command subkey.
    if (Test-Path -LiteralPath $root) {
        Remove-Item -LiteralPath $root -Recurse -Force
    }
    New-Item -Path $root -Force | Out-Null
    # Leave (Default) unset. MUIVerb is the visible name; a default string beside it hides the submenu.
    Set-ItemProperty -Path $root -Name "MUIVerb" -Value "UnveilZip"
    Set-ItemProperty -Path $root -Name "SubCommands" -Value ""
    Set-ItemProperty -Path $root -Name "MultiSelectModel" -Value "Player"
    Set-ItemProperty -Path $root -Name "Icon" -Value $icon

    foreach ($item in $items) {
        $verb = Join-Path $root "shell\$($item.Name)"
        New-Item -Path "$verb\command" -Force | Out-Null
        Set-ItemProperty -Path $verb -Name "(Default)" -Value $item.Label
        $cmd = "`"$resolved`" --action $($item.Action) `"%1`""
        Set-ItemProperty -Path "$verb\command" -Name "(Default)" -Value $cmd
    }
}

Write-Host "Registered UnveilZip extract submenu for: $resolved"
