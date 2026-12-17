$ErrorActionPreference="Stop"
Set-Location $PSScriptRoot
python .\verify-4B32A.py
exit $LASTEXITCODE
