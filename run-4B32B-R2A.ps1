$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
python .\investigate-4B32B-R2A.py
if ($LASTEXITCODE -ne 0) { throw "Discovery failed; retain evidence ZIP" }
