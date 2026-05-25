# Intune Build Checklist

Use this checklist to build the policy/app/remediation set in Microsoft Intune.

## 1. Confirm Prerequisites

- Intune-managed Windows device population exists.
- Devices are Microsoft Entra joined, Microsoft Entra hybrid joined, or otherwise supported for Intune Management Extension.
- Microsoft Defender for Endpoint connector is enabled in Intune.
- Windows hosts are onboarded to MDE.
- Microsoft Defender Antivirus is in Active mode on target hosts.
- WSL2 is approved for the target device population.
- An internally approved/tested MDE WSL plug-in MSI is available in a trusted package source.

## 2. Create WSL Settings Catalog Profile

Path:

```text
Intune admin center > Devices > Configuration profiles > Create > New policy > Windows 10 and later > Settings catalog
```

Search for:

```text
Windows Subsystem for Linux
```

Recommended settings:

| Setting | Value |
| --- | --- |
| Allow the Windows Subsystem For Linux | Enabled |
| Allow WSL1 | Disabled |
| Allow the Inbox version of the Windows Subsystem For Linux | Disabled |
| Allow the debug shell | Disabled |
| Allow custom kernel configuration | Disabled |
| Allow kernel command line configuration | Disabled |
| Allow custom system distribution configuration | Disabled |
| Allow custom networking configuration | Disabled or evaluate based on network requirements |
| Allow user setting firewall configuration | Disabled |
| Allow nested virtualization | Disabled unless required |
| Allow kernel debugging | Disabled |

Assign this profile to the same Windows population or a scoped developer endpoint group.

## 3. Prepare Win32 App Content

Example source layout:

```text
C:\Intune\MDE-WSLPlugin\Source\DefenderPlugin-x64-approved.msi
C:\Intune\MDE-WSLPlugin\Output\
```

Package with:

```powershell
.\packaging\package-win32-app.ps1 `
  -IntuneWinAppUtilPath C:\Tools\IntuneWinAppUtil.exe `
  -SourceFolder C:\Intune\MDE-WSLPlugin\Source `
  -SetupFile DefenderPlugin-x64-approved.msi `
  -OutputFolder C:\Intune\MDE-WSLPlugin\Output
```

## 4. Create Win32 App

Path:

```text
Intune admin center > Apps > All apps > Create > Windows app (Win32)
```

Upload the generated `.intunewin` file.

Suggested metadata:

| Field | Value |
| --- | --- |
| Name | Microsoft Defender for Endpoint plug-in for WSL |
| Publisher | Microsoft |
| Category | Security |
| Install behavior | System |
| Device restart behavior | No specific action |

Program commands:

```text
Install command: msiexec.exe /i "DefenderPlugin-x64-approved.msi" /qn /norestart
Uninstall command: msiexec.exe /x "{MSI-PRODUCT-CODE}" /qn /norestart
```

Return codes:

| Code | Type |
| --- | --- |
| 0 | Success |
| 3010 | Soft reboot |
| 1641 | Hard reboot |
| 1618 | Retry |

## 5. Configure Requirements

Built-in requirements:

| Requirement | Value |
| --- | --- |
| Operating system architecture | 64-bit |
| Minimum operating system | Windows 10 21H2 or later, or your enterprise baseline |

Additional requirement rule:

```text
Requirement type: Script
Script file: scripts/01-win32-requirement-wsl2-mde-active.ps1
Run script as 32-bit process on 64-bit clients: No
Run this script using the logged-on credentials: No
Enforce script signature check: No, unless your script signing chain is deployed
Select output data type: Integer
Operator: Equals
Value: 1
```

The requirement script checks Store WSL version `2.0.7.0` or later, MDE onboarding state, the Sense service, and Microsoft Defender Antivirus Active mode. It does not try to enumerate every user's WSL distro from system context. Validate active distro runtime behavior after install by launching WSL and running `healthcheck.exe`.

## 6. Configure Detection Rule

Detection rules:

```text
Rules format: Use a custom detection script
Script file: scripts/02-win32-detection-mde-wsl-plugin.ps1
Run script as 32-bit process on 64-bit clients: No
Enforce script signature check: No, unless your script signing chain is deployed
```

## 7. Assign The App

Assignment:

```text
Required > target Windows device group
```

Recommended approach:

- Include a Windows developer endpoint group, pilot first.
- Expand to production after Defender portal visibility is confirmed.
- Use device groups for immediate deployment behavior.

## 8. Optional Remediation Package

Path:

```text
Intune admin center > Devices > Scripts and remediations > Create script package
```

Scripts:

```text
Detection: scripts/03-remediation-detect-mde-wsl-plugin.ps1
Remediation: scripts/04-remediation-install-mde-wsl-plugin.ps1
```

Settings:

```text
Run this script using the logged-on credentials: No
Enforce script signature check: No, unless signing is configured
Run script in 64-bit PowerShell: Yes
Schedule: Daily or weekly
```

Before uploading the remediation script, replace these placeholders:

```text
REPLACE_WITH_INTERNAL_MSI_URI
REPLACE_WITH_REAL_SHA256
```

## 9. Pilot Validation

On a pilot endpoint:

```powershell
.\scripts\06-collect-endpoint-state.ps1
.\scripts\05-local-validate-mde-wsl-plugin.ps1
```

Then run Microsoft's health check directly:

```powershell
& "$env:ProgramFiles\Microsoft Defender for Endpoint plug-in for WSL\tools\healthcheck.exe"
```

In the Defender portal:

```text
Device inventory > filter by tag WSL2
```

## 10. Production Monitoring

Monitor these views:

- Intune app install status.
- Intune remediation status.
- Defender portal Device inventory with WSL2 tag.
- Advanced Hunting queries in `hunting/mde-wsl2-advanced-hunting.kql`.

## Rollback

To stop installation:

- Remove or pause the Required Win32 app assignment.
- Disable the remediation package assignment.

To remove the plug-in:

- Assign the Win32 app uninstall intent to a controlled device group, or run:

```text
msiexec.exe /x "{MSI-PRODUCT-CODE}" /qn /norestart
```
