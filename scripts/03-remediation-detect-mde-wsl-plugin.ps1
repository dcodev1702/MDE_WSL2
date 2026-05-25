# Intune Remediation detection script.
# Exit 0 means no remediation required. Exit 1 means remediation required.

function Test-MdeHostReady {
    try {
        $onboardingState = Get-ItemPropertyValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows Advanced Threat Protection\Status' -Name OnboardingState -ErrorAction Stop
        if ($onboardingState -ne 1) {
            return $false
        }

        $senseService = Get-Service -Name Sense -ErrorAction Stop
        if ($senseService.Status -ne 'Running') {
            return $false
        }

        $defenderStatus = Get-MpComputerStatus -ErrorAction Stop
        if ($defenderStatus.AMRunningMode -ne 'Normal') {
            return $false
        }

        return $true
    }
    catch {
        return $false
    }
}

function Test-Wsl2Present {
    $wslExecutable = Join-Path $env:WINDIR 'System32\wsl.exe'
    if (-not (Test-Path -Path $wslExecutable -PathType Leaf)) {
        return $false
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
        return $false
    }

    return ($wslVersion -ge [version]'2.0.7.0')
}

function Test-MdeWslPluginInstalled {
    $pluginRoot = Join-Path $env:ProgramFiles 'Microsoft Defender for Endpoint plug-in for WSL'
    $healthCheckPath = Join-Path $pluginRoot 'tools\healthcheck.exe'
    $pluginDllPath = Join-Path $pluginRoot 'plug-in\DefenderforEndpointPlug-in.dll'

    return ((Test-Path -Path $healthCheckPath -PathType Leaf) -and (Test-Path -Path $pluginDllPath -PathType Leaf))
}

try {
    $operatingSystem = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
    if ([version]$operatingSystem.Version -lt [version]'10.0.19044') {
        Write-Output 'Not applicable: unsupported Windows version.'
        exit 0
    }

    if ($operatingSystem.OSArchitecture -notmatch '64') {
        Write-Output 'Not applicable: non-x64 operating system.'
        exit 0
    }

    if ($operatingSystem.Caption -match 'multi-session') {
        Write-Output 'Not applicable: Windows multi-session is unsupported.'
        exit 0
    }
}
catch {
    Write-Output 'Not applicable: unable to query operating system.'
    exit 0
}

if (-not (Test-MdeHostReady)) {
    Write-Output 'Not applicable: MDE host prerequisites are not met.'
    exit 0
}

if (-not (Test-Wsl2Present)) {
    Write-Output 'Not applicable: WSL2 2.0.7.0 or later not detected.'
    exit 0
}

if (Test-MdeWslPluginInstalled) {
    Write-Output 'Compliant: MDE WSL plug-in is installed.'
    exit 0
}

Write-Output 'Noncompliant: WSL2 detected and MDE WSL plug-in is missing.'
exit 1
