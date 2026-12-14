---
id: defender-live-response-system-execution
name: Microsoft Defender XDR Live Response SYSTEM code execution
basedOn: Thomas Naunheim | https://www.cloud-architekt.net/abuse-detection-live-response-tier0/
severity: Critical
targetTier: ControlPlane
---

## Summary
Microsoft Defender for Endpoint / Defender XDR Live Response provides an interactive remote shell on onboarded Windows, macOS, and Linux devices, accessible via the Defender portal or programmatically through the MDE `MachineAction` API. An identity granted Defender XDR Unified RBAC Live Response permissions (`microsoft.xdr/secops/securitydata/liveresponse-advanced/manage` or `liveresponse-basic/manage`), the Entra ID `Security Administrator` or `Security Operator` role, or a workload identity consented with the Microsoft Defender for Endpoint API (`WindowsDefenderATP`) `Machine.LiveResponse` and `Library.Manage` application permissions can upload scripts to the tenant-wide Live Response library and execute them as `NT AUTHORITY\SYSTEM` (or `root`) via `MsSense.exe` / `SenseIR.exe`. Targeting an Active Directory domain controller, hybrid identity server, or Privileged Access Workstation (PAW/SAW) enables direct Tier 0 takeover — such as creating a Domain Admin account, extracting the NTDS database, or planting an Azure PowerShell `PostImportScripts` hook to exfiltrate a Global Administrator's Microsoft Graph access token.

## Prerequisite
Defender XDR Unified RBAC role granting Live Response (`liveresponse-advanced/manage` or `liveresponse-basic/manage`), the Entra ID `Security Administrator` or `Security Operator` role, or control of a service principal granted `Machine.LiveResponse` (and `Library.Manage` for script upload) on Microsoft Threat Protection (Defender ATP).

## Steps
1. Enumerate Defender-onboarded devices to identify Tier 0 / Control Plane targets such as Active Directory domain controllers, Entra Connect servers, or Privileged Access Workstations (PAWs/SAWs).
2. Upload a PowerShell script to the tenant-wide Live Response library (via the Microsoft Defender portal or the MDE API using `Library.Manage`) and initiate a Live Response session against the target endpoint via the portal or the `MachineAction` API (`Machine.LiveResponse`).
3. Execute the script (`run`) or collect sensitive files (`getfile`) in `NT AUTHORITY\SYSTEM` / `root` context — for example, creating a rogue Domain Admin account or exfiltrating the NTDS database (`ntds.dit`) from a domain controller.
4. On a PAW/SAW, plant a payload such as an Azure PowerShell `Az.Resources` `PostImportScripts` script (or harvest cached credentials, session cookies, or Primary Refresh Tokens) to exfiltrate a Tier 0 administrator's Microsoft Graph or Azure ARM access token and escalate to Control Plane control.

## Roles
- EntraID | Security Administrator
- EntraID | Security Operator

## Permissions
- Microsoft Threat Protection (Defender ATP) | Machine.LiveResponse | Application
- Microsoft Threat Protection (Defender ATP) | Machine.LiveResponse | Delegated
- Microsoft Threat Protection (Defender ATP) | Library.Manage | Application
- Microsoft Threat Protection (Defender ATP) | Library.Manage | Delegated

## References
- Thomas Naunheim — Abuse and Detection of M365D Live Response for privilege escalation on Control Plane (Tier0) assets | https://www.cloud-architekt.net/abuse-detection-live-response-tier0/
- Microsoft Learn — Investigate entities on devices using live response in Microsoft Defender for Endpoint | https://learn.microsoft.com/defender-endpoint/live-response
- Microsoft Learn — Microsoft Defender XDR Unified role-based access control (RBAC) | https://learn.microsoft.com/defender-xdr/manage-rbac
- M365Permissions — How to Audit Microsoft Defender XDR Roles | https://m365permissions.com/articles/audit-microsoft-defender-xdr-roles
- MITRE ATT&CK T1059 — Command and Scripting Interpreter | https://attack.mitre.org/techniques/T1059/
