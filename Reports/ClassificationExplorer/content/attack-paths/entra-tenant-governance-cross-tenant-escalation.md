---
id: entra-tenant-governance-cross-tenant-escalation
name: Tenant Governance Administrator to Global Administrator via attacker-controlled governing tenant
basedOn: Fabian Bader & Thomas Naunheim | https://www.glueckkanja.com/en/posts/2026-12-14-entra-tenant-governance-privilege-escalation
severity: Critical
targetTier: ControlPlane
---

## Summary
Microsoft Entra Tenant Governance lets a governing tenant manage governed tenants without B2B accounts: a role-assignable group in the governing tenant receives Entra ID role assignments (GDAP delegated access) in the governed tenant. Unlike GDAP for partners, where only a Global Administrator of the customer can approve the request, every step of the three-step handshake in the governed tenant (send invitation, receive request, accept request) only requires the Tenant Governance Administrator role. An actor holding this role in a victim tenant who also controls any other tenant can invite that tenant as governing tenant, have it request Global Administrator and accept the request themselves, turning the role into full tenant takeover. MSRC confirmed this as intended behavior; the defect (the role was not labeled as privileged and its tenantGovernance role actions were missing from the Microsoft Graph role definition) was remediated in July 2026 (VULN-195642).

## Prerequisite
An active Tenant Governance Administrator assignment in the victim (governed) tenant plus Global Administrator (or equivalent) in any attacker-controlled tenant used as governing tenant. Tenant Governance Relationship Administrator alone is not sufficient in the victim tenant because it cannot accept governance requests.

## Steps
1. In the attacker-controlled tenant A, create a role-assignable security group (for example "Remote Global Admin") and add an attacker-controlled user as member.
2. In tenant A, enable "Allow other tenants to send governance invitations to this tenant" and create a governance policy template that maps the Global Administrator role to the role-assignable group.
3. In the victim tenant B, use the Tenant Governance Administrator role to open Tenant Governance > Sent invitations and send a governance invitation targeting a domain of tenant A.
4. In tenant A, open Governed tenants > Received invitations and answer with a governance request based on the "Global Admin" policy template.
5. In tenant B, use the Tenant Governance Administrator role again to open Governing tenants > Received requests and accept the pending governance request; the relationship is created and the group in tenant A now holds Global Administrator in tenant B.
6. Sign in to tenant B as the attacker-controlled user from tenant A (service provider user access) and act as Global Administrator.
7. Establish persistence that survives revocation of the relationship, for example create a cloud-only backdoor user in tenant B, assign Global Administrator and register a passkey, or add credentials to privileged service principals.

## Actions
- EntraID | microsoft.directory/tenantGovernance/requests/allProperties/update
- EntraID | microsoft.directory/tenantGovernance/relationships/create

## Permissions
- Microsoft Graph | TenantGovernance-Invitation.ReadWrite.All | Delegated
- Microsoft Graph | TenantGovernance-Request.ReadWrite.All | Delegated
- Microsoft Graph | TenantGovernance-Relationship.ReadWrite.All | Delegated

## Roles
- EntraID | Tenant Governance Administrator

## Mitigations
- Treat every Entra ID role holding microsoft.directory/tenantGovernance/relationships/create, relationships/allProperties/update, requests/create or requests/allProperties/update as Control Plane (Tier 0); today this is Tenant Governance Administrator (marked privileged since July 2026). Assign it only eligible via PIM with approval and to Tier 0 accounts on privileged access workstations.
- Block unauthorized service providers with Conditional Access: include Guest or external users > Service provider users for all external Microsoft Entra organizations, exclude only approved MSSP/CSP and governing tenants by tenant ID, target all resources and grant Block access. Validate in Report-only mode first to avoid locking out legitimate delegated administration.
- Restrict user consent and review applications holding the delegated TenantGovernance-Invitation.ReadWrite.All, TenantGovernance-Request.ReadWrite.All, TenantGovernance-Relationship.ReadWrite.All or TenantGovernance-PolicyTemplate.ReadWrite.All scopes, as they let a signed-in Tenant Governance Administrator drive the handshake through that app.
- After revoking an unauthorized relationship, hunt for persistence created during the delegated session (new users, role assignments, authentication methods, app and service principal credentials, federation and Conditional Access changes).

## Detection
- Alert on Entra ID AuditLogs operations SendGovernanceInvitation, ReceiveGovernanceInvitation, DeleteReceivedGovernanceInvitation, AcceptRejectGovernanceRequest, CreateGovernanceRelationshipGoverned and "Update a partner cross-tenant access setting"; each should map to an approved change.
- Monitor the notification e-mails received by the governed tenant: it is notified when a governance request is pending, whereas the notification that a request was accepted and the relationship created is sent to the governing tenant — which, in this scenario, is attacker-controlled. Do not rely on e-mail alone; correlate with the audit events above and review relationship state.
- Regularly review governance relationships: the Entra portal only shows the Group ID of the governing tenant and these assignments are not returned by the Roles and administrators blade or the Microsoft Graph roleManagement roleAssignments endpoint. Microsoft Defender XDR resolves the group display name; EntraOps reports the role assignments with their EAM classification and, with access to the governing tenant, resolves (nested) group members.
- Review sign-ins of service provider users from unknown external tenants and new cloud-only accounts or Global Administrator assignments created by them.

## References
- Fabian Bader & Thomas Naunheim — Privilege Escalation via Entra Tenant Governance | https://www.glueckkanja.com/en/posts/2026-12-14-entra-tenant-governance-privilege-escalation
- Thomas Naunheim — B2B or Not 2B? Cross-Tenant Delegated Administration with Tenant Governance | https://www.cloud-architekt.net/tenant-governance-relationship-cross-tenant-delegation/
- Microsoft Learn — Microsoft Entra built-in roles: Tenant Governance Administrator | https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/permissions-reference#tenant-governance-administrator
- Microsoft Learn — Set up a governance relationship | https://learn.microsoft.com/en-us/entra/id-governance/tenant-governance/how-to-set-up-governance-relationship
- MicrosoftDocs entra-docs — Tenant Governance Administrator marked as privileged (commit) | https://github.com/MicrosoftDocs/entra-docs/commit/2c1c74551a015648ddef68b9c3164b561ea8191a
- AzAdvertizer — Entra ID role changes for Tenant Governance Administrator | https://www.azadvertizer.net/azEntraIdRoleChangesAdvertizer.html?roleId=1981f584-96e9-4a6f-95b0-f522373f8fae
- EntraOps | https://github.com/Cloud-Architekt/EntraOps
- MITRE ATT&CK T1199 — Trusted Relationship | https://attack.mitre.org/techniques/T1199/
- MITRE ATT&CK T1098.003 — Additional Cloud Roles | https://attack.mitre.org/techniques/T1098/003/
