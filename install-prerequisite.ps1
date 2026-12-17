param([Parameter(Mandatory=$true)][string]$SdkRoot,[Parameter(Mandatory=$true)][string]$SdkManager,[Parameter(Mandatory=$true)][ValidatePattern('^(platforms;android-35|cmake;[0-9]+\.[0-9]+\.[0-9]+)$')][string]$Component)
$ErrorActionPreference='Stop'
if (!(Test-Path $SdkManager)) { throw 'sdkmanager missing' }
& $SdkManager "--sdk_root=$SdkRoot" --install $Component
if ($LASTEXITCODE -ne 0) { throw 'Installation failed' }
