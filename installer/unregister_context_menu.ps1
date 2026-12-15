param(
    [string]$ExePath = ""
)

if ([string]::IsNullOrWhiteSpace($ExePath)) {
    $ExePath = Join-Path (Split-Path -Parent $PSScriptRoot) "UnveilZip.exe"
}

if ([string]::IsNullOrWhiteSpace($ExePath)) {
    Write-Error "ExePath is empty."
    exit 1
}

if (-not (Test-Path -LiteralPath $ExePath -PathType Leaf)) {
    Write-Error "ExePath is not an executable file: $ExePath"
    exit 1
}

$resolved = (Resolve-Path -LiteralPath $ExePath).Path
& $resolved --unregister-context-menu
exit $LASTEXITCODE
