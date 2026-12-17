$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
if (Test-Path original) { throw 'Move previous original directory first' }
if (Test-Path evidence) { throw 'Move previous adapted evidence first' }
Expand-Archive -LiteralPath original-3C.zip -DestinationPath original
& powershell -NoProfile -ExecutionPolicy Bypass -File original/run-reactive.ps1
$originalCode = $LASTEXITCODE
& powershell -NoProfile -ExecutionPolicy Bypass -File run-adapted.ps1
$adaptedCode = $LASTEXITCODE
@{original=$originalCode;adapted=$adaptedCode} | ConvertTo-Json | Set-Content comparison-status.json
if ($originalCode -ne 0 -or $adaptedCode -ne 0) { exit 1 }
