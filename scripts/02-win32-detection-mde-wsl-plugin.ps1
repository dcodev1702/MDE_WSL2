# Intune Win32 detection rule for Microsoft Defender for Endpoint plug-in for WSL.
# Intune detects the app when this script exits 0 and writes to STDOUT.

$ErrorActionPreference = 'SilentlyContinue'

$pluginRoot = Join-Path $env:ProgramFiles 'Microsoft Defender for Endpoint plug-in for WSL'
$healthCheckPath = Join-Path $pluginRoot 'tools\healthcheck.exe'
$pluginDllPath = Join-Path $pluginRoot 'plug-in\DefenderforEndpointPlug-in.dll'

if ((Test-Path -Path $healthCheckPath -PathType Leaf) -and (Test-Path -Path $pluginDllPath -PathType Leaf)) {
    Write-Output 'Microsoft Defender for Endpoint plug-in for WSL installed'
    exit 0
}

exit 1
