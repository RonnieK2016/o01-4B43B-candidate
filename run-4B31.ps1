$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
python .\verify-4B31.py
if ($LASTEXITCODE -ne 0) { throw "4B.3.1 failed; preserve evidence" }
