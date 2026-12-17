$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
python .\verify-4B32B.py
if ($LASTEXITCODE -ne 0) { throw "Verification failed; retain evidence" }
