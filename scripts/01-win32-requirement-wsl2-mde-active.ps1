# Intune Win32 requirement rule for Microsoft Defender for Endpoint plug-in for WSL.
# STDOUT must be integer 1 for applicable, 0 for not applicable. Exit code must be 0.

function Complete-Requirement {
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet(0, 1)]
        [int]$Value
    )

    Write-Output $Value
    exit 0
}

try {
    $operatingSystem = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
}
catch {
    Complete-Requirement -Value 0
}

if ([version]$operatingSystem.Version -lt [version]'10.0.19044') {
    Complete-Requirement -Value 0
}

if ($operatingSystem.OSArchitecture -notmatch '64') {
    Complete-Requirement -Value 0
}

if ($operatingSystem.Caption -match 'multi-session') {
    Complete-Requirement -Value 0
}

try {
    $onboardingState = Get-ItemPropertyValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows Advanced Threat Protection\Status' -Name OnboardingState -ErrorAction Stop
    if ($onboardingState -ne 1) {
        Complete-Requirement -Value 0
    }

    $senseService = Get-Service -Name Sense -ErrorAction Stop
    if ($senseService.Status -ne 'Running') {
        Complete-Requirement -Value 0
    }

    $defenderStatus = Get-MpComputerStatus -ErrorAction Stop
    if ($defenderStatus.AMRunningMode -ne 'Normal') {
        Complete-Requirement -Value 0
    }
}
catch {
    Complete-Requirement -Value 0
}

$wslExecutable = Join-Path $env:WINDIR 'System32\wsl.exe'
if (-not (Test-Path -Path $wslExecutable -PathType Leaf)) {
    Complete-Requirement -Value 0
}

$wslVersion = $null
$wslVersionOutput = & $wslExecutable --version 2>$null | ForEach-Object { $_ -replace "`0", '' }

foreach ($outputLine in $wslVersionOutput) {
    if ($outputLine -match '^\s*WSL version:\s*([0-9]+(\.[0-9]+){1,3})') {
        $wslVersion = [version]$Matches[1]
        break
    }
}

if (-not $wslVersion) {
    Complete-Requirement -Value 0
}

if ($wslVersion -lt [version]'2.0.7.0') {
    Complete-Requirement -Value 0
}

Complete-Requirement -Value 1
