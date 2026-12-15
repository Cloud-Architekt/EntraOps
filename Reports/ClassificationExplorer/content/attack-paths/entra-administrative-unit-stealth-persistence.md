---
id: entra-administrative-unit-stealth-persistence
name: Entra ID Administrative Units stealth persistence (HiddenMembership & RMAU)
basedOn: Katie Knowles (Datadog Security Labs) | https://securitylabs.datadoghq.com/articles/abusing-entra-id-administrative-units/
severity: High
targetTier: ControlPlane
---

## Summary
An attacker with Privileged Role Administrator, Global Administrator, or a service principal holding `AdministrativeUnit.ReadWrite.All` together with `RoleManagement.ReadWrite.Directory` can abuse two legitimate Microsoft Entra Administrative Unit (AU) properties for sticky, concealed persistence. First, creating an AU with `visibility: HiddenMembership` and assigning a backdoor account a scoped role (such as Authentication Administrator or User Administrator) over sensitive target users hides the AU's membership from security analysts using roles like Security Administrator or Security Reader, making the AU appear empty in the portal while still allowing the backdoor account to reset credentials or MFA methods on its members. Second, placing an attacker-controlled backdoor account inside a Restricted Management Administrative Unit (`isMemberManagementRestricted: true`) blocks tenant-wide administrators (including Global Administrators without a scoped AU role) from resetting, disabling, or deleting the backdoor until the RMAU is explicitly discovered and dismantled.

## Prerequisite
Global Administrator, Privileged Role Administrator, or control of a service principal consented with `AdministrativeUnit.ReadWrite.All` and `RoleManagement.ReadWrite.Directory`. `AdministrativeUnit.ReadWrite.All` (or a custom role with `microsoft.directory/administrativeUnits/allProperties/allTasks`) only covers creating the AU and managing its members; the scoped role assignment additionally requires `RoleManagement.ReadWrite.Directory` or Privileged Role Administrator.

## Steps
1. Create a new Administrative Unit with `visibility: HiddenMembership` via Microsoft Graph (`POST /v1.0/directory/administrativeUnits`) and add high-value target users as members.
2. Using Privileged Role Administrator or `RoleManagement.ReadWrite.Directory`, grant an attacker-controlled low-privilege backdoor account a scoped role assignment (for example Authentication Administrator or User Administrator) over the HiddenMembership AU so it retains account-takeover reach that is concealed from Security Readers and Security Administrators.
3. Optionally create a second Administrative Unit with `isMemberManagementRestricted: true` (Restricted Management AU) and place the attacker-controlled backdoor account inside it without granting scoped management roles to defenders.
4. Use the concealed scoped role assignment to reset credentials or clear MFA methods on target accounts, while the RMAU impedes standard tenant-level containment and remediation.

## Actions
- EntraID | microsoft.directory/administrativeUnits/allProperties/allTasks

## Roles
- EntraID | Privileged Role Administrator
- EntraID | Global Administrator

## Permissions
- Microsoft Graph | AdministrativeUnit.ReadWrite.All | Application
- Microsoft Graph | AdministrativeUnit.ReadWrite.All | Delegated
- Microsoft Graph | RoleManagement.ReadWrite.Directory | Application
- Microsoft Graph | RoleManagement.ReadWrite.Directory | Delegated

## References
- Katie Knowles (Datadog Security Labs) — Hidden in Plain Sight: Abusing Entra ID Administrative Units for Sticky Persistence | https://securitylabs.datadoghq.com/articles/abusing-entra-id-administrative-units/
- Datadog Security Labs — Creating immutable users through a bug in Entra ID restricted administrative units (patched Feb 2025) | https://securitylabs.datadoghq.com/articles/creating-immutable-users-entra-id-administrative-units/
- Microsoft Learn — Restricted management administrative units in Microsoft Entra ID | https://learn.microsoft.com/entra/identity/role-based-access-control/admin-units-restricted-management
- MITRE ATT&CK T1098.003 — Additional Cloud Roles | https://attack.mitre.org/techniques/T1098/003/
