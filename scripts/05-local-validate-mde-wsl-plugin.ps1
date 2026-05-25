# Local validation helper for Microsoft Defender for Endpoint plug-in for WSL.
# Run from an elevated PowerShell prompt after Intune installation.

$ErrorActionPreference = 'Continue'

$pluginRoot = Join-Path $env:ProgramFiles 'Microsoft Defender for Endpoint plug-in for WSL'
$healthCheckPath = Join-Path $pluginRoot 'tools\healthcheck.exe'

Write-Output '=== MDE WSL Plug-in Local Validation ==='

if (-not (Test-Path -Path $healthCheckPath -PathType Leaf)) {
    Write-Output "Missing health check tool: $healthCheckPath"
    exit 1
}

$wslExecutable = Join-Path $env:WINDIR 'System32\wsl.exe'
if (Test-Path -Path $wslExecutable -PathType Leaf) {
    Write-Output '--- WSL version ---'
    & $wslExecutable --version

    Write-Output '--- WSL distributions ---'
    & $wslExecutable --list --verbose
}
else {
    Write-Output 'wsl.exe not found.'
}

Write-Output '--- MDE host state ---'
try {
    $onboardingState = Get-ItemPropertyValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows Advanced Threat Protection\Status' -Name OnboardingState -ErrorAction Stop
    Write-Output "MDE OnboardingState: $onboardingState"
}
catch {
    Write-Output 'Unable to read MDE OnboardingState.'
}

try {
    $senseService = Get-Service -Name Sense -ErrorAction Stop
    Write-Output "Sense service status: $($senseService.Status)"
}
catch {
    Write-Output 'Sense service not found.'
}

try {
    $defenderStatus = Get-MpComputerStatus -ErrorAction Stop
    Write-Output "AMRunningMode: $($defenderStatus.AMRunningMode)"
    Write-Output "AntivirusEnabled: $($defenderStatus.AntivirusEnabled)"
    Write-Output "RealTimeProtectionEnabled: $($defenderStatus.RealTimeProtectionEnabled)"
}
catch {
    Write-Output 'Unable to query Get-MpComputerStatus.'
}

Write-Output '--- MDE WSL healthcheck.exe ---'
& $healthCheckPath
exit $LASTEXITCODE
