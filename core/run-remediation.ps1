$ErrorActionPreference='Stop'
Set-Location $PSScriptRoot
python .\verify.py
exit $LASTEXITCODE
