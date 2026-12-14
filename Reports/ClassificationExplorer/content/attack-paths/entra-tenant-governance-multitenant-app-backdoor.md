---
id: entra-tenant-governance-multitenant-app-backdoor
name: Tenant Governance multitenant application provisioning and backdoor credentials
basedOn: Fabian Bader & Thomas Naunheim (glueckkanja) | https://www.glueckkanja.com/en/posts/2026-12-14-entra-tenant-governance-privilege-escalation
severity: Critical
targetTier: ControlPlane
---

## Summary
A Tenant Governance relationship can include a multitenant application configuration. When the governance request is accepted, the application defined by the governing tenant is provisioned as a service principal in the governed tenant and its application permissions are granted without a separate admin consent by a Global or Privileged Role Administrator. Tenant Governance Administrator is documented to provision first-party and third-party service principals, manage app role assignments and grant delegated permissions through the Tenant Governance application. An attacker who controls the governing tenant (see the Tenant Governance Administrator escalation path) gains an app-only workload identity with, for example, RoleManagement.ReadWrite.Directory or Application.ReadWrite.All in the victim tenant. The provisioned service principal is removed when the relationship is revoked, but credentials or role assignments it placed on other objects remain.

## Prerequisite
Ability to accept a governance request in the governed tenant (Tenant Governance Administrator) for a relationship from an attacker-controlled governing tenant whose policy template includes a multitenant application with high-privileged Microsoft Graph application permissions.

## Steps
1. In the attacker-controlled governing tenant, register a multitenant application and request high-privileged Microsoft Graph application permissions such as RoleManagement.ReadWrite.Directory or Application.ReadWrite.All.
2. Add the multitenant application configuration to the governance policy template used for the governance request (optionally together with delegated Entra ID roles for a role-assignable group).
3. Complete the invitation and request handshake and accept the governance request in the victim tenant with the Tenant Governance Administrator role.
4. The application is provisioned as service principal in the victim tenant and its application permissions are granted as part of the relationship.
5. Authenticate app-only with the application's credential (held in the governing tenant) against the victim tenant.
6. Use RoleManagement.ReadWrite.Directory to assign Control Plane roles, or Application.ReadWrite.All to add backdoor secrets or certificates to other privileged service principals.
7. Even after the relationship and its service principal are revoked, the backdoor credentials and role assignments placed on other objects persist until they are remediated manually.

## Actions
- EntraID | microsoft.directory/tenantGovernance/requests/allProperties/update
- EntraID | microsoft.directory/tenantGovernance/relationships/create

## Permissions
- Microsoft Graph | TenantGovernance-Request.ReadWrite.All | Delegated

## Roles
- EntraID | Tenant Governance Administrator

## Mitigations
- Classify Tenant Governance Administrator as Control Plane and protect it with PIM approval, as accepting a request implicitly grants application permissions that would otherwise require Global or Privileged Role Administrator consent.
- Before accepting a governance request, review the multitenant application configuration and the requested application permissions, not only the delegated Entra ID roles.

## Detection
- Correlate AcceptRejectGovernanceRequest and CreateGovernanceRelationshipGoverned AuditLogs events with "Add service principal", "Add app role assignment to service principal" and "Consent to application" events in the same time window.
- Alert on credential changes ("Add service principal credentials", "Update application - Certificates and secrets management") and role assignments performed by service principals owned by external tenants.
- Inventory service principals whose AppOwnerOrganizationId belongs to a governing tenant and classify their granted application permissions with EntraOps.

## References
- Fabian Bader & Thomas Naunheim — Privilege Escalation via Entra Tenant Governance | https://www.glueckkanja.com/en/posts/2026-12-14-entra-tenant-governance-privilege-escalation
- Microsoft Learn — Microsoft Entra built-in roles: Tenant Governance Administrator | https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/permissions-reference#tenant-governance-administrator
- Microsoft Learn — Set up a governance relationship | https://learn.microsoft.com/en-us/entra/id-governance/tenant-governance/how-to-set-up-governance-relationship
- MITRE ATT&CK T1199 — Trusted Relationship | https://attack.mitre.org/techniques/T1199/
- MITRE ATT&CK T1098.001 — Additional Cloud Credentials | https://attack.mitre.org/techniques/T1098/001/
