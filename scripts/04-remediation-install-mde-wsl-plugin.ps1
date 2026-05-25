# Intune Remediation install script for Microsoft Defender for Endpoint plug-in for WSL.
# Replace the URI and SHA-256 placeholders before uploading to Intune.
# Do not place secrets, SAS tokens, or credentials in this script.

$ErrorActionPreference = 'Stop'

$msiUri = 'REPLACE_WITH_INTERNAL_MSI_URI'
$expectedSha256 = 'REPLACE_WITH_REAL_SHA256'
$workingDirectory = Join-Path $env:ProgramData 'MDE-WSLPlugin'
$msiPath = Join-Path $workingDirectory 'DefenderPlugin-x64-approved.msi'

if ($msiUri -eq 'REPLACE_WITH_INTERNAL_MSI_URI' -or $expectedSha256 -eq 'REPLACE_WITH_REAL_SHA256') {
    Write-Output 'Remediation script placeholders must be replaced before deployment.'
    exit 1
}

try {
    New-Item -Path $workingDirectory -ItemType Directory -Force | Out-Null

    Invoke-WebRequest -Uri $msiUri -OutFile $msiPath -UseBasicParsing

    $actualSha256 = (Get-FileHash -Path $msiPath -Algorithm SHA256).Hash
    if ($actualSha256 -ne $expectedSha256) {
        Write-Output 'MSI hash validation failed.'
        exit 1
    }

    $installProcess = Start-Process -FilePath msiexec.exe -ArgumentList "/i `"$msiPath`" /qn /norestart" -Wait -PassThru

    if ($installProcess.ExitCode -in @(0, 3010, 1641)) {
        Write-Output "MDE WSL plug-in installation completed with exit code $($installProcess.ExitCode)."
        exit 0
    }

    Write-Output "MDE WSL plug-in installation failed with exit code $($installProcess.ExitCode)."
    exit $installProcess.ExitCode
}
catch {
    Write-Output "Remediation failed: $($_.Exception.Message)"
    exit 1
}
