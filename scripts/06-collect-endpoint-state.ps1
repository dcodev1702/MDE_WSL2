# Local inventory helper for testing WSL2 and MDE prerequisite detection.

$ErrorActionPreference = 'Continue'

Write-Output '=== Endpoint State For MDE WSL2 Intune Targeting ==='

Write-Output '--- Operating system ---'
try {
    $operatingSystem = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
    [pscustomobject]@{
        Caption = $operatingSystem.Caption
        Version = $operatingSystem.Version
        BuildNumber = $operatingSystem.BuildNumber
        OSArchitecture = $operatingSystem.OSArchitecture
    } | Format-List
}
catch {
    Write-Output "Unable to query operating system: $($_.Exception.Message)"
}

Write-Output '--- MDE status ---'
try {
    $onboardingState = Get-ItemPropertyValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows Advanced Threat Protection\Status' -Name OnboardingState -ErrorAction Stop
    Write-Output "OnboardingState: $onboardingState"
}
catch {
    Write-Output 'OnboardingState: unavailable'
}

try {
    $senseService = Get-Service -Name Sense -ErrorAction Stop
    Write-Output "Sense service status: $($senseService.Status)"
}
catch {
    Write-Output 'Sense service: unavailable'
}

try {
    $defenderStatus = Get-MpComputerStatus -ErrorAction Stop
    Write-Output "AMRunningMode: $($defenderStatus.AMRunningMode)"
    Write-Output "AntivirusEnabled: $($defenderStatus.AntivirusEnabled)"
    Write-Output "RealTimeProtectionEnabled: $($defenderStatus.RealTimeProtectionEnabled)"
    Write-Output "AntispywareSignatureVersion: $($defenderStatus.AntispywareSignatureVersion)"
}
catch {
    Write-Output 'Get-MpComputerStatus: unavailable'
}

Write-Output '--- WSL status ---'
$wslExecutable = Join-Path $env:WINDIR 'System32\wsl.exe'
if (Test-Path -Path $wslExecutable -PathType Leaf) {
    & $wslExecutable --version
    & $wslExecutable --list --verbose
}
else {
    Write-Output 'wsl.exe not found.'
}

Write-Output '--- MDE WSL plug-in files ---'
$pluginRoot = Join-Path $env:ProgramFiles 'Microsoft Defender for Endpoint plug-in for WSL'
$healthCheckPath = Join-Path $pluginRoot 'tools\healthcheck.exe'
$pluginDllPath = Join-Path $pluginRoot 'plug-in\DefenderforEndpointPlug-in.dll'

[pscustomobject]@{
    PluginRootExists = Test-Path -Path $pluginRoot
    HealthCheckExists = Test-Path -Path $healthCheckPath -PathType Leaf
    PluginDllExists = Test-Path -Path $pluginDllPath -PathType Leaf
    HealthCheckPath = $healthCheckPath
    PluginDllPath = $pluginDllPath
} | Format-List
