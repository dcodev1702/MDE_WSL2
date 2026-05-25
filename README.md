# MDE WSL2 Intune Deployment And Hunting Guide

This folder contains a practical Microsoft Intune and Microsoft Defender XDR approach for finding Windows endpoints that appear to have WSL2 activity, determining whether the Microsoft Defender for Endpoint plug-in for WSL is reporting, and deploying the plug-in through Intune.

The most useful discovery pattern in this project is the KQL that finds Windows devices with WSL-related process evidence and then checks whether Defender sees an associated Linux WSL device through `DeviceInfo.HostDeviceId`.

## Scenario

You have Windows endpoints managed by Intune. Microsoft Defender for Endpoint is already installed and running in Active mode on the Windows host. Some devices have WSL2 installed or used, but the MDE WSL2 plug-in might not be installed yet.

The goal is to answer two questions:

1. Which Windows endpoints show WSL/WSL2-related evidence?
2. Which of those endpoints already have an associated MDE-visible Linux WSL device?

## Key Idea

When the MDE WSL2 plug-in is working, Defender can show WSL as a Linux logical device in `DeviceInfo`. That Linux row has a `HostDeviceId` pointing back to the Windows host.

Before the plug-in is installed, that Linux logical-device row usually does not exist. In that case, KQL must infer WSL presence from Windows host telemetry such as:

- `wsl.exe`
- `wslhost.exe`
- `wslservice.exe`
- `wslrelay.exe`
- `vmmem` / `vmmemWSL`
- `lxss` registry or process references

## Primary KQL

This query returns unique Windows devices in `MachineGroup == "EUROPE"` that have WSL-related process evidence. It then adds a column showing whether an associated Linux WSL device is visible in `DeviceInfo`.

```kusto
let Lookback = 30d;
let EuropeWindowsDevices =
DeviceInfo
| where Timestamp > ago(Lookback)
| where MachineGroup == "EUROPE"
| where OSPlatform startswith "Windows"
| summarize arg_max(Timestamp, DeviceName, MachineGroup, OSPlatform, OSVersion) by DeviceId;
let WindowsDevicesWithWslEvidence =
DeviceProcessEvents
| where Timestamp > ago(Lookback)
| where FileName has_any ("wsl", "vmmem", "lxss")
   or ProcessCommandLine has_any ("wsl", "vmmem", "lxss")
   or InitiatingProcessFileName has_any ("wsl", "vmmem", "lxss")
   or InitiatingProcessCommandLine has_any ("wsl", "vmmem", "lxss")
| summarize LastWslEvidence = max(Timestamp),
            EventCount = count(),
            ProcessNames = make_set(FileName, 20),
            SampleCommandLines = make_set(ProcessCommandLine, 10),
            SampleInitiatingProcessNames = make_set(InitiatingProcessFileName, 10)
  by DeviceId
| join kind=inner EuropeWindowsDevices on DeviceId;
let AssociatedMdeWslLinuxDevices =
DeviceInfo
| where Timestamp > ago(Lookback)
| where OSPlatform == "Linux"
| where isnotempty(HostDeviceId)
| summarize MdeWslLinuxDeviceCount = dcount(DeviceId),
            AssociatedLinuxDeviceNames = make_set(DeviceName, 50),
            AssociatedLinuxDeviceIds = make_set(DeviceId, 50),
            LastAssociatedLinuxDeviceSeen = max(Timestamp)
  by HostDeviceId;
WindowsDevicesWithWslEvidence
| join kind=leftouter AssociatedMdeWslLinuxDevices on $left.DeviceId == $right.HostDeviceId
| extend MdeWsl2PluginInstalledOnAssociatedLinuxDevice = iff(coalesce(MdeWslLinuxDeviceCount, 0) > 0, "Yes", "No")
| project DeviceName,
          DeviceId,
          MachineGroup,
          OSPlatform,
          OSVersion,
          LastWslEvidence,
          EventCount,
          ProcessNames,
          MdeWsl2PluginInstalledOnAssociatedLinuxDevice,
          MdeWslLinuxDeviceCount,
          AssociatedLinuxDeviceNames,
          AssociatedLinuxDeviceIds,
          LastAssociatedLinuxDeviceSeen,
          SampleCommandLines,
          SampleInitiatingProcessNames
| sort by MdeWsl2PluginInstalledOnAssociatedLinuxDevice asc, LastWslEvidence desc
```

## Status Interpretation

Markdown renderer support for inline color varies. If your renderer strips HTML styling, use the plain `Yes` or `No` value in the `MdeWsl2PluginInstalledOnAssociatedLinuxDevice` column.

| Column value | Color where supported | Meaning | Suggested action |
| --- | --- | --- | --- |
| `Yes` | <span style="color:#15803d;font-weight:700">Yes</span> | Defender sees an associated Linux WSL device via `DeviceInfo.HostDeviceId`, which strongly indicates the MDE WSL2 plug-in is installed/onboarded and the WSL instance has reported. | Validate health with `healthcheck.exe` during pilot, then monitor normally. |
| `No` | <span style="color:#b91c1c;font-weight:700">No</span> | The Windows device has WSL-related process evidence, but no associated Linux WSL device is visible to MDE during the lookback window. This is your likely "WSL2 present/used but plug-in not reporting" population. | Prioritize these endpoints for Intune Win32 app deployment or remediation. |

## How To Tune The Query

Change the target machine group:

```kusto
| where MachineGroup == "EUROPE"
```

Change the lookback window:

```kusto
let Lookback = 30d;
```

Reduce output noise by removing sample columns after validation:

```kusto
SampleCommandLines,
SampleInitiatingProcessNames
```

Keep `ProcessNames` while piloting. It shows which WSL-related names are actually appearing in your tenant, which is helpful because `vmmemWSL.exe` does not always surface consistently.

## Important Limitations

KQL is telemetry-based. It can show observed behavior and inventory signals, but it is not always a perfect current-state software inventory.

- A device with WSL2 installed but unused during the lookback window might not appear.
- A device with WSL2 installed before telemetry retention might not show registry evidence.
- A device with the plug-in installed but no long-running WSL distro might not immediately show an associated Linux WSL device.
- Microsoft notes that WSL2 instances can take time to appear in the Defender portal after the distro runs long enough.

For exact current-state enforcement, use Intune Win32 app requirements, detection rules, and/or Remediations in addition to KQL.

## Recommended Intune Control Pattern

Use three Intune controls:

1. WSL configuration profile
   - Use the Intune Settings Catalog for Windows Subsystem for Linux settings.
   - Disable WSL1.
   - Disable unsupported or high-risk WSL customizations such as custom kernel and kernel command line settings.

2. Required Win32 app
   - Package the MDE WSL plug-in MSI as a Win32 app.
   - Assign it to the Windows device population that may use WSL2.
   - Use a custom requirement script to install only on devices where WSL2 is present and MDE is healthy/active.
   - Use a custom detection script to report installed state.

3. Optional Intune Remediation
   - Run daily or weekly to detect drift.
   - If WSL2 exists and the plug-in is missing, reinstall it from a trusted internal source.

## Detection Scope Note

The Win32 app requirement script defines "WSL2 present" as Store WSL being present and reporting WSL version `2.0.7.0` or later. This is intentional. Intune Win32 app requirement scripts run in system context, while WSL distributions are commonly installed per user. A system-context script should not be treated as a complete inventory of every user's active distro state.

Microsoft's plug-in validation still requires a running WSL distro and may take time to appear in the Defender portal. Deploying the plug-in once Store WSL2 is present ensures the endpoint is ready when a user starts WSL, and the health/portal validation steps confirm the runtime state after use.

## Why Win32 App Instead Of Only Remediation

A Win32 app is the primary deployment vehicle because Intune Win32 apps can carry installer content, run in system context, define requirement rules, define detection rules, and report app installation state. Remediations are useful as an audit and repair layer, but they do not natively carry large installer content like a Win32 app package.

## Artifact Map

| Path | Purpose |
| --- | --- |
| `intune-build-checklist.md` | Step-by-step Intune portal configuration. |
| `scripts/01-win32-requirement-wsl2-mde-active.ps1` | Win32 app requirement rule: returns `1` only when WSL2 and MDE prerequisites are met. |
| `scripts/02-win32-detection-mde-wsl-plugin.ps1` | Win32 app detection rule: detects the plug-in files. |
| `scripts/03-remediation-detect-mde-wsl-plugin.ps1` | Remediation detection: exits `1` when WSL2 exists and the plug-in is missing. |
| `scripts/04-remediation-install-mde-wsl-plugin.ps1` | Remediation install script using an internal MSI URL and SHA-256 verification. |
| `scripts/05-local-validate-mde-wsl-plugin.ps1` | Local validation wrapper for plug-in health checks. |
| `scripts/06-collect-endpoint-state.ps1` | Local inventory helper for testing detection logic. |
| `packaging/package-win32-app.ps1` | Helper to package the MSI with IntuneWinAppUtil.exe. |
| `hunting/mde-wsl2-advanced-hunting.kql` | Advanced Hunting queries for WSL2 inventory, pre-plugin discovery, and plug-in visibility. |

## Deployment Flow

1. Stage the MDE WSL plug-in MSI version approved by your change process:
   - Microsoft Defender portal: https://security.microsoft.com
   - Settings > Endpoints > Onboarding
   - Select Windows Subsystem for Linux 2 (plug-in)
   - Keep the installer in a trusted internal package source once it has been tested and approved.

2. Put the MSI in a packaging source folder, for example:

   ```powershell
   C:\Intune\MDE-WSLPlugin\Source\DefenderPlugin-x64-approved.msi
   ```

3. Package the MSI:

    ```powershell
    .\packaging\package-win32-app.ps1 `
       -IntuneWinAppUtilPath C:\Tools\IntuneWinAppUtil.exe `
       -SourceFolder C:\Intune\MDE-WSLPlugin\Source `
       -SetupFile DefenderPlugin-x64-approved.msi `
       -OutputFolder C:\Intune\MDE-WSLPlugin\Output
    ```

4. Create an Intune Win32 app from the generated `.intunewin` file.

5. Configure the install command:

   ```text
   msiexec.exe /i "DefenderPlugin-x64-approved.msi" /qn /norestart
   ```

6. Configure the uninstall command using the MSI product code extracted by Intune or from the MSI property table:

   ```text
   msiexec.exe /x "{MSI-PRODUCT-CODE}" /qn /norestart
   ```

7. Add the custom requirement script:

   ```text
   scripts/01-win32-requirement-wsl2-mde-active.ps1
   ```

   Recommended Intune requirement settings:

   - Run script as 32-bit process on 64-bit clients: No
   - Run using logged-on credentials: No
   - Output data type: Integer
   - Operator: Equals
   - Value: 1

8. Add the custom detection script:

   ```text
   scripts/02-win32-detection-mde-wsl-plugin.ps1
   ```

9. Assign the app as Required to your target Windows device group.

10. Monitor app deployment, then validate in the Defender portal by filtering Device inventory for the WSL2 tag.

## WSL Settings Catalog Baseline

Create a Windows Settings Catalog profile and search for Windows Subsystem for Linux.

Recommended settings:

| Setting | Recommended value | Reason |
| --- | --- | --- |
| Allow the Windows Subsystem For Linux | Enabled | Allows WSL when approved by the organization. |
| Allow WSL1 | Disabled | The MDE plug-in supports WSL2. Microsoft recommends disabling WSL1 for this scenario. |
| Allow the Inbox version of the Windows Subsystem For Linux | Disabled | Prefer Store WSL for enterprise WSL policy support. |
| Allow custom kernel configuration | Disabled | MDE WSL plug-in does not support custom kernels. |
| Allow kernel command line configuration | Disabled | MDE WSL plug-in does not support custom kernel command line configurations. |
| Allow custom system distribution configuration | Disabled | Reduces unsupported WSL configurations. |
| Allow the debug shell | Disabled | Reduces administrative bypass/debug exposure. |
| Allow passthrough disk mount | Disabled or tightly scoped | Depends on developer requirements and risk tolerance. |

## Validation

On a test endpoint, wait at least five minutes after installation. Start a WSL distro, then run:

```powershell
& "$env:ProgramFiles\Microsoft Defender for Endpoint plug-in for WSL\tools\healthcheck.exe"
```

Expected Microsoft Learn baseline:

- Plug-in Version: `1.24.522.2` or later
- WSL Version: `2.0.7.0` or later
- Defender App Version: `101.24032.0007` or later
- Defender Health Status: Healthy

The WSL logical device can take up to 30 minutes to appear in the Defender portal after a distro is running long enough.

## Operating Notes

- The plug-in is not supported on ARM64 devices.
- The plug-in is not supported on Windows 10/11 multi-session variants.
- If `WslService` is running during installation, Microsoft notes the installer stops it.
- Plug-in version `1.24.522.2` and later supports updates through Windows Update.
- Use the internally approved/tested MSI for Intune packaging rather than automatically repackaging every newly published version.
- Avoid pinning detection to a single plug-in version; detect presence and health instead.
- Do not put secrets, SAS tokens, or credentials in Intune scripts.

## Microsoft Learn And Portal Links

- Microsoft Defender for Endpoint plug-in for WSL: https://learn.microsoft.com/en-us/defender-endpoint/mde-plugin-wsl
- Add, assign, and monitor a Win32 app in Intune: https://learn.microsoft.com/en-us/intune/intune-service/apps/apps-win32-add
- Prepare Win32 app content for upload: https://learn.microsoft.com/en-us/intune/intune-service/apps/apps-win32-prepare
- Intune Remediations: https://learn.microsoft.com/en-us/intune/intune-service/fundamentals/remediations
- Intune settings for WSL: https://learn.microsoft.com/en-us/windows/wsl/intune
- Configure Microsoft Defender for Endpoint with Intune: https://learn.microsoft.com/en-us/intune/intune-service/protect/advanced-threat-protection-configure
- Microsoft Defender portal: https://security.microsoft.com
- Microsoft Intune admin center: https://intune.microsoft.com
