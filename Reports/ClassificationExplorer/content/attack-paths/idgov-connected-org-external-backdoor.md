---
id: idgov-connected-org-external-backdoor
name: Connected organization backdoor in Entitlement Management
basedOn: Katie Knowles (Datadog Security Labs) | https://securitylabs.datadoghq.com/articles/entra-access-packages-part-2-escalations/
severity: High
targetTier: ManagementPlane
---

## Summary
A Connected organization administrator (or a service principal with `EntitlementManagement.ReadWrite.All`) can register an attacker-controlled external Entra tenant as a connected organization in Identity Governance. When an access package policy permits requests from "All configured connected organizations" — or when combined with a Catalog owner / Access package manager role that adds the malicious connected organization to an access package policy — the attacker can repeatedly onboard external guest accounts from their own tenant with pre-bundled group memberships, applications, or directory/Azure roles for persistent cross-tenant access.

## Prerequisite
The Connected organization administrator Identity Governance role (or `EntitlementManagement.ReadWrite.All`), plus either an existing access package policy targeting all configured connected organizations or the ability to modify an access package policy.

## Steps
1. Using the Connected organization administrator role or an app-only Graph token, register an attacker-controlled external Entra tenant as a connected organization in Entitlement Management.
2. Identify an access package whose policy allows requests from all configured connected organizations (or, if also holding Catalog owner / Access package manager, add the attacker-controlled connected organization to a target access package policy with auto-approval).
3. Request the access package as a user from the attacker-controlled external tenant via the My Access portal.
4. Receive an automatically invited guest account in the victim tenant provisioned with the access package's bundled resources, establishing external persistence.

## Actions
- IdentityGovernance | microsoft.entitlementManagement/ConnectedOrganization/allTasks

## Roles
- IdentityGovernance | Connected organization administrator

## Permissions
- Microsoft Graph | EntitlementManagement.ReadWrite.All | Application

## References
- Katie Knowles (Datadog Security Labs) — Age of Entitlement: Attacking Entra's access packages (Part 2) | https://securitylabs.datadoghq.com/articles/entra-access-packages-part-2-escalations/
- Katie Knowles (Datadog Security Labs) — Age of Entitlement: Securing Entra's access packages (Part 3) | https://securitylabs.datadoghq.com/articles/entra-access-packages-part-3-security/
- Microsoft Learn — Add a connected organization in entitlement management | https://learn.microsoft.com/entra/id-governance/entitlement-management-organization
- MITRE ATT&CK T1136.003 — Create Account: Cloud Account | https://attack.mitre.org/techniques/T1136/003/
