$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
python .\verify.py
if ($LASTEXITCODE -ne 0) { throw "Verification failed: $LASTEXITCODE" }
