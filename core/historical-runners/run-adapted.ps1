$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
if (Test-Path evidence) { throw "Move existing evidence directory before running again" }
New-Item -ItemType Directory -Force evidence | Out-Null
function Run-Stage($name, [string[]]$arguments) {
  & dart @arguments 2>&1 | Out-File "evidence/$name.txt" -Encoding utf8
  $code = $LASTEXITCODE
  Add-Content "evidence/$name.txt" "exit=$code"
  Get-Content "evidence/$name.txt"
  if ($code -ne 0) { throw "$name failed: $code" }
}
Get-ChildItem lib,bin -Recurse -File | Get-FileHash -Algorithm SHA256 | Format-List | Out-File evidence/source-hashes.txt
Copy-Item pubspec.lock evidence/expected-pubspec.lock
Run-Stage version @('--version')
Run-Stage resolve @('pub','get','--enforce-lockfile')
Copy-Item pubspec.lock evidence/pubspec.lock
Run-Stage deps @('pub','deps')
Run-Stage analyze @('analyze')
Run-Stage security @('run','bin/security.dart')
Run-Stage sqlite @('run','bin/probe.dart','sqlite')
Run-Stage drift @('run','bin/probe.dart','drift')
Run-Stage transaction @('run','bin/transaction.dart')

Run-Stage reservation @('run','bin/reservation.dart')

Run-Stage coordinator @('run','bin/coordinator.dart')

Run-Stage boundary @('run','bin/boundary.dart')

Run-Stage cleanup @('run','bin/cleanup.dart')

Run-Stage cancellation @('run','bin/cancellation.dart')

Run-Stage reactive @('run','bin/reactive.dart')
