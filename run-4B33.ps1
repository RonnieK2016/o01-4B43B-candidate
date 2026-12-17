$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
python .\verify-4B33.py
if ($LASTEXITCODE -ne 0) { throw "Verification failed; retain evidence ZIP and directory" }
