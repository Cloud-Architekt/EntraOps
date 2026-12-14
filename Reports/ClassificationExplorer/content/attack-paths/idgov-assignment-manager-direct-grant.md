---
id: idgov-assignment-manager-direct-grant
name: Access package assignment manager direct grant
basedOn: Microsoft Learn | https://learn.microsoft.com/entra/id-governance/entitlement-management-delegate
severity: High
targetTier: ControlPlane
---

## Summary
An Access package assignment manager can create access-package assignments and grants directly — bypassing the access package’s request and approval workflow. A service principal granted the Microsoft Graph application permission EntitlementManagement.ReadWrite.All can perform the same catalog-wide management with an app-only token. If a catalog publishes an access package that provisions a privileged group, application role, API permission, non-`isPrivileged` Entra role with broad external impact (such as Exchange Administrator or Power Platform Administrator), or Azure role, either identity can grant it to a controlled principal via the first-party `Azure AD Identity Governance - Directory Management` actor, sidestepping approvals and access reviews. Because delegated Identity Governance roles are not Entra directory roles, their holders lack automatic directory-role protections unless explicitly isolated in an RMAU.

## Prerequisite
Either the Access package assignment manager delegated role over the relevant catalog, or control of a service principal consented with EntitlementManagement.ReadWrite.All. The catalog must publish an access package provisioning privileged access.

## Steps
1. Identify an access package that provisions privileged access (for example membership of a Tier 0 role-assignable group, an onboarded API permission, or a sensitive directory role such as Exchange Administrator).
2. As assignment manager, or using an app-only Graph token, create a direct assignment or grant of that access package to a controlled principal, bypassing the request-and-approval policy.
3. The first-party `Azure AD Identity Governance - Directory Management` service principal delivers the provisioned group membership, role, or application permission.
4. Use the inherited access to reach Control Plane resources.

## Actions
- IdentityGovernance | microsoft.entitlementManagement/AccessPackageCatalog/AccessPackage/GrantRequests/allTasks
- IdentityGovernance | microsoft.entitlementManagement/AccessPackageCatalog/AccessPackage/Grants/allTasks

## Roles
- IdentityGovernance | AccessPackage assignment manager

## Permissions
- Microsoft Graph | EntitlementManagement.ReadWrite.All | Application

## References
- Thomas Naunheim — Escalating privileges as a catalog owner in Entra Identity Governance | https://www.cloud-architekt.net/elm-escalating-privileges-as-catalog-owner/
- Katie Knowles (Datadog Security Labs) — Age of Entitlement: Attacking Entra's access packages (Part 2) | https://securitylabs.datadoghq.com/articles/entra-access-packages-part-2-escalations/
- Katie Knowles (Datadog Security Labs) — Age of Entitlement: Securing Entra's access packages (Part 3) | https://securitylabs.datadoghq.com/articles/entra-access-packages-part-3-security/
- Microsoft Learn — Delegate access governance to access package managers | https://learn.microsoft.com/entra/id-governance/entitlement-management-delegate
- Microsoft Learn — View, add, and remove access package assignments | https://learn.microsoft.com/entra/id-governance/entitlement-management-access-package-assignments
- Microsoft Learn — EntitlementManagement.ReadWrite.All permission reference | https://learn.microsoft.com/graph/permissions-reference#entitlementmanagementreadwriteall
- Thomas Naunheim — Classification of Identity Governance delegation and roles | https://github.com/Cloud-Architekt/EntraOps
- MITRE ATT&CK T1098.003 — Additional Cloud Roles | https://attack.mitre.org/techniques/T1098/003/
