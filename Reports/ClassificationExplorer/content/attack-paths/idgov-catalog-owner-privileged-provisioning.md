---
id: idgov-catalog-owner-privileged-provisioning
name: Entitlement Management catalog owner privileged provisioning
basedOn: Thomas Naunheim | https://github.com/Cloud-Architekt/EntraOps
severity: Critical
targetTier: ControlPlane
---

## Summary
A Catalog owner (or Access package manager) over an Entitlement Management catalog that contains a privileged resource — a role-assignable group, a Tier 0 group with an active directory-role assignment, a privileged application, an onboarded `OAuthApplication` API permission, or a non-`isPrivileged` Entra role with high external blast radius (such as Exchange Administrator, Billing Administrator, Power Platform Administrator, or Azure DevOps Administrator) — can publish an access package and an auto-approval assignment policy that provisions that resource, then self-request it to inherit elevated access. Because assignments are executed by the first-party service principal `Azure AD Identity Governance - Directory Management`, the delegated manager needs no privileged Entra directory role. Delegated Identity Governance managers also receive no automatic Entra directory-role protections (such as Authentication Administrator reset blocks) unless explicitly protected with an RMAU and Conditional Access. Stale catalog-level `OAuthApplication` resources can also remain onboarded after access packages are deleted without appearing in the catalog portal UI (Microsoft mitigated a related MSRC bypass in June 2026 by repeating resource-owner validation whenever API permissions are added to an access package). A service principal with `EntitlementManagement.ReadWrite.All` has an equivalent app-only, tenant-wide path over catalog-onboarded resources. EntraOps resolves the delegated roles dynamically (scope-aware), so a catalog containing Tier 0 objects makes the delegated role itself Tier 0.

## Prerequisite
Either a delegated Identity Governance role over a catalog containing privileged objects (Catalog owner or Access package manager), or control of a service principal consented with EntitlementManagement.ReadWrite.All.

## Steps
1. Identify an access-package catalog that contains a privileged resource (for example a role-assignable group with an active Global Administrator assignment, an onboarded `OAuthApplication` API permission, or a sensitive directory role such as Exchange Administrator).
2. As Catalog owner, Access package manager, or with an app-only Graph token, create an access package (or modify an existing policy) that provisions that resource with an assignment policy that auto-approves requests from a controlled user, service principal, or Agent ID.
3. Request the access package for a controlled principal; the first-party `Azure AD Identity Governance - Directory Management` service principal fulfills the group, directory-role, or app-role assignment.
4. Inherit the provisioned directory-role, group, or API permission assignment to operate with Control Plane access.

## Actions
- IdentityGovernance | microsoft.entitlementManagement/allEntities/allTasks
- IdentityGovernance | microsoft.entitlementManagement/AccessPackageCatalog/AccessPackage/allTasks

## Roles
- IdentityGovernance | Catalog owner
- IdentityGovernance | AccessPackages manager

## Permissions
- Microsoft Graph | EntitlementManagement.ReadWrite.All | Application

## References
- Thomas Naunheim — Escalating privileges as a catalog owner in Entra Identity Governance | https://www.cloud-architekt.net/elm-escalating-privileges-as-catalog-owner/
- Katie Knowles (Datadog Security Labs) — Age of Entitlement: Attacking Entra's access packages (Part 2) | https://securitylabs.datadoghq.com/articles/entra-access-packages-part-2-escalations/
- Katie Knowles (Datadog Security Labs) — Age of Entitlement: Understanding Entra's access packages (Part 1) | https://securitylabs.datadoghq.com/articles/entra-access-packages-part-1-privileges/
- Katie Knowles (Datadog Security Labs) — Age of Entitlement: Securing Entra's access packages (Part 3) | https://securitylabs.datadoghq.com/articles/entra-access-packages-part-3-security/
- Thomas Naunheim — Classification of Identity Governance delegation and roles | https://github.com/Cloud-Architekt/EntraOps
- Microsoft Learn — Delegate access governance to access package managers | https://learn.microsoft.com/entra/id-governance/entitlement-management-delegate
- Microsoft Learn — EntitlementManagement.ReadWrite.All permission reference | https://learn.microsoft.com/graph/permissions-reference#entitlementmanagementreadwriteall
- Emilien Socchi — Tiering Entra roles and application permissions based on attack paths | https://www.emiliensocchi.io/tiering-entra-roles-and-application-permissions-based-on-attack-paths/
- MITRE ATT&CK T1098.003 — Additional Cloud Roles | https://attack.mitre.org/techniques/T1098/003/
