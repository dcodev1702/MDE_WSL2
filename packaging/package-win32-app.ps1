# Helper script to package the MDE WSL plug-in MSI as an Intune Win32 app.

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$IntuneWinAppUtilPath,

    [Parameter(Mandatory = $true)]
    [string]$SourceFolder,

    [Parameter(Mandatory = $true)]
    [string]$SetupFile,

    [Parameter(Mandatory = $true)]
    [string]$OutputFolder
)

$ErrorActionPreference = 'Stop'

if (-not (Test-Path -Path $IntuneWinAppUtilPath -PathType Leaf)) {
    throw "IntuneWinAppUtil.exe not found at: $IntuneWinAppUtilPath"
}

if (-not (Test-Path -Path $SourceFolder -PathType Container)) {
    throw "Source folder not found at: $SourceFolder"
}

$setupFilePath = Join-Path $SourceFolder $SetupFile
if (-not (Test-Path -Path $setupFilePath -PathType Leaf)) {
    throw "Setup file not found at: $setupFilePath"
}

New-Item -Path $OutputFolder -ItemType Directory -Force | Out-Null

$argumentList = @(
    '-c', $SourceFolder,
    '-s', $SetupFile,
    '-o', $OutputFolder,
    '-q'
)

$packageProcess = Start-Process -FilePath $IntuneWinAppUtilPath -ArgumentList $argumentList -Wait -PassThru

if ($packageProcess.ExitCode -ne 0) {
    throw "IntuneWinAppUtil.exe failed with exit code $($packageProcess.ExitCode)."
}

Write-Output "Package created in: $OutputFolder"
