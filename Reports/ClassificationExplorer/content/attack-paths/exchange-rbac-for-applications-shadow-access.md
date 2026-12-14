---
id: exchange-rbac-for-applications-shadow-access
name: Exchange Online RBAC for Applications shadow mailbox access
basedOn: Forestall & Microsoft Learn | https://forestall.io/resources/detection-rules/application-granted-mailbox-wide-access
severity: High
targetTier: ManagementPlane
---

## Summary
Exchange Online **RBAC for Applications** allows an Exchange Administrator — or a service principal holding `Exchange.ManageAsApp` with an Exchange admin role — to assign application roles such as `Application Mail.Read`, `Application Mail.ReadWrite`, or `Application Mail.Send` directly inside Exchange Online (`New-ManagementRoleAssignment`). Because these grants are stored and evaluated inside Exchange Online independently of Microsoft Entra ID app role assignments, they do not appear in Entra ID enterprise application permission blades or Entra consent audit logs. As legacy EWS `full_access_as_app` is retired, Exchange RBAC for Applications becomes a stealthy shadow-access mechanism for tenant-wide or scoped mailbox exfiltration and persistence.

## Prerequisite
The Exchange Administrator role, or control of a service principal granted `Exchange.ManageAsApp` paired with an Exchange Online role capable of creating management role assignments. An Application Administrator can consent to `Exchange.ManageAsApp`, but that alone is not sufficient: the service principal also needs an Exchange admin role, which Application Administrator cannot assign.

## Steps
1. Authenticate to Exchange Online PowerShell as an Exchange Administrator or as a service principal holding `Exchange.ManageAsApp`.
2. Register an attacker-controlled Entra ID application's service principal inside Exchange Online (`New-ServicePrincipal`) if not already present.
3. Grant the service principal an Exchange application role such as `Application Mail.Read` or `Application Mail.ReadWrite` via `New-ManagementRoleAssignment`, without adding any corresponding `Mail.Read` permission in Entra ID.
4. Authenticate as the application and access target mailboxes via Microsoft Graph or Exchange APIs while remaining invisible to Entra-only API permission audits.

## Roles
- EntraID | Exchange Administrator

## Permissions
- Exchange Online | Exchange.ManageAsApp | Application

## References
- Forestall — Application Granted Access to All Mailboxes Detection (Exchange RBAC for Applications) | https://forestall.io/resources/detection-rules/application-granted-mailbox-wide-access
- Microsoft Learn — Role Based Access Control for Applications in Exchange Online | https://learn.microsoft.com/exchange/permissions-exo/application-rbac
- Microsoft Learn — App-only authentication in Exchange Online PowerShell | https://learn.microsoft.com/powershell/exchange/app-only-auth-powershell-v2
- MITRE ATT&CK T1098.003 — Additional Cloud Roles | https://attack.mitre.org/techniques/T1098/003/
