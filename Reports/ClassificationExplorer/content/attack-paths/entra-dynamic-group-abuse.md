---
id: entra-dynamic-group-abuse
name: Dynamic Group membership rule manipulation
basedOn: Microsoft Learn | https://learn.microsoft.com/en-us/entra/identity/users/groups-dynamic-membership
severity: High
targetTier: ControlPlane
---

## Summary
By modifying the dynamic membership rule of a dynamic security group that has been granted privileged Azure RBAC or used as an eligible group in an Entitlement Management access package policy, an attacker can construct a rule that explicitly matches their own low-privilege user account — or update a basic user attribute (such as `user.department` via `microsoft.directory/users/basic/update`) to satisfy an existing weak filter. Entra ID will automatically add the attacker to the privileged group, granting its Azure RBAC permissions or indirect eligibility to self-request an auto-approved access package. The same group operation can be performed app-only by a service principal with Group.ReadWrite.All. This only applies to ordinary dynamic security groups: role-assignable groups (`isAssignableToRole` = `true`) can never use dynamic membership — their membership type must be `Assigned` — so this technique cannot target a role-assignable group directly. The path also only works against groups (and the attacker's own user object) that are not isolated in a Restricted Management Administrative Unit (RMAU), since RMAU-protected objects can't be modified by tenant-wide Groups/User/Intune Administrator roles.

## Prerequisite
Permissions to update dynamic group membership rules, or control of a service principal consented with Group.ReadWrite.All, for an existing privileged dynamic security group that is not protected by an RMAU. Updating a user attribute instead requires the relevant user-write permission.

## Steps
1. Identify a dynamic security group — not a role-assignable group — that holds privileged access (e.g., Azure RBAC Owner) or grants eligibility in an Entitlement Management access package policy, and is not placed in an RMAU.
2. Use the delegated role or an app-only Graph token to edit the dynamic membership rule of the group to include a condition that matches an attacker-controlled user (e.g., matching the exact `userPrincipalName` or a specific extension attribute), or update the attacker's own user attribute (such as `department`) to match the existing rule.
3. Wait for the Entra ID dynamic group processing engine to update the membership.
4. Inherit the group's privileged access directly, or self-request the eligible access package to escalate privileges.

## Actions
- EntraID | microsoft.directory/groups/dynamicMembershipRule/update
- EntraID | microsoft.directory/users/basic/update

## Roles
- EntraID | Groups Administrator
- EntraID | Intune Administrator
- EntraID | User Administrator

## Permissions
- Microsoft Graph | Group.ReadWrite.All | Application
- Microsoft Graph | Group.ReadWrite.All | Delegated

## References
- Microsoft Docs — Dynamic membership rules for groups | https://learn.microsoft.com/en-us/entra/identity/users/groups-dynamic-membership
- Katie Knowles (Datadog Security Labs) — Age of Entitlement: Attacking Entra's access packages (Part 2) | https://securitylabs.datadoghq.com/articles/entra-access-packages-part-2-escalations/
- Katie Knowles (Datadog Security Labs) — Age of Entitlement: Securing Entra's access packages (Part 3) | https://securitylabs.datadoghq.com/articles/entra-access-packages-part-3-security/
- Microsoft Learn — Use Microsoft Entra groups to manage role assignments (role-assignable groups can't use dynamic membership) | https://learn.microsoft.com/entra/identity/role-based-access-control/groups-concept
- Microsoft Learn — Group.ReadWrite.All permission reference | https://learn.microsoft.com/graph/permissions-reference#groupreadwriteall
- MITRE ATT&CK T1098.004 — Account Manipulation: Cloud Groups | https://attack.mitre.org/techniques/T1098/004/
