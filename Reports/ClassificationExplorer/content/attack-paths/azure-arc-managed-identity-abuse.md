---
id: azure-arc-managed-identity-abuse
name: Azure Arc Connected Machine extension execution and HIMDS token theft
basedOn: Cloud Security Wire & Microsoft Learn | https://cloudsecuritywire.com/articles/azure-arc-cve-2026-26117-himds-privilege-escalation-rbac-abuse/
severity: High
targetTier: ControlPlane
---

## Summary
Azure Arc-enabled servers onboard on-premises and multi-cloud machines into Azure Resource Manager and attach a system-assigned managed identity accessible through the local Hybrid Instance Metadata Service (HIMDS). An attacker holding an Azure RBAC role with `Microsoft.HybridCompute/machines/extensions/write` (such as `Azure Connected Machine Resource Administrator` or `Contributor`) can deploy a Custom Script Extension onto an Arc-connected server to execute arbitrary commands as `SYSTEM` / `root` — or use the agent-native Run Command (preview, `Microsoft.HybridCompute/machines/runCommands/write`, Connected Machine agent 1.33+) that requires no extension — harvest the server's managed identity bearer token from HIMDS, and pivot into Azure RBAC or Microsoft Graph with whatever privileges that identity holds. When the Arc-enabled server is itself a Tier 0 asset (such as an Active Directory domain controller, Certificate Authority, or Entra Connect server), the same remote execution directly compromises the Control Plane; Microsoft advises treating subscription or management group admins as equivalent to local administrators on such Arc-connected Tier 0 assets. (The same HIMDS pivot was also highlighted by CVE-2026-26117, patched in Arc Agent v1.61 in March 2026, which allowed local non-admin users on unpatched Arc servers to escalate to SYSTEM and steal HIMDS tokens.)

## Prerequisite
An Azure RBAC role granting `Microsoft.HybridCompute/machines/extensions/write` or `Microsoft.HybridCompute/machines/runCommands/write` (for example `Azure Connected Machine Resource Administrator` or `Contributor`) over an Azure Arc-enabled server that is a Tier 0 asset or whose system-assigned managed identity holds privileged Azure RBAC or Entra/Graph roles, and whose local agent configuration does not block remote execution (extension allowlist or disabled Run Command).

## Steps
1. Enumerate Azure Arc-enabled servers (`Microsoft.HybridCompute/machines`) in accessible subscriptions or resource groups and identify Tier 0 assets (domain controllers, Certificate Authorities, Entra Connect servers) or machines whose system-assigned managed identity holds privileged Azure RBAC or Microsoft Graph roles.
2. Deploy a Custom Script Extension (`Microsoft.HybridCompute/machines/extensions/write`) or create a Run Command (`Microsoft.HybridCompute/machines/runCommands/write`) on the target Arc-connected server to execute attacker-controlled commands with elevated privileges. On a Tier 0 asset, this already yields Control Plane access (for example creating a Domain Admin or extracting credentials).
3. From the elevated payload, perform the HIMDS challenge-response handshake against `http://localhost:40342/metadata/identity/oauth2/token` to retrieve an access token for the Arc server's managed identity.
4. Use the stolen managed identity token to pivot into Azure Resource Manager, Key Vault, or Microsoft Graph and escalate to Control Plane access.

## Actions
- Azure | Microsoft.HybridCompute/machines/extensions/write
- Azure | Microsoft.HybridCompute/machines/runCommands/write

## Roles
- Azure | Azure Connected Machine Resource Administrator
- Azure | Contributor

## References
- Microsoft Learn — Authenticate against Azure resources with Azure Arc-enabled servers (HIMDS) | https://learn.microsoft.com/azure/azure-arc/servers/managed-identity-authentication
- Microsoft Learn — Azure built-in roles (Azure Connected Machine Resource Administrator) | https://learn.microsoft.com/azure/role-based-access-control/built-in-roles/management-and-governance#azure-connected-machine-resource-administrator
- Microsoft Learn — Run command on Azure Arc-enabled servers (preview) | https://learn.microsoft.com/azure/azure-arc/servers/run-command
- Microsoft Learn — Azure Arc-enabled servers security overview (Security considerations for Tier 0 assets) | https://learn.microsoft.com/azure/azure-arc/servers/security-overview
- Cloud Security Wire — CVE-2026-26117: Azure Arc LPE Lets Low-Privilege Users Steal Cloud Identity Tokens | https://cloudsecuritywire.com/articles/azure-arc-cve-2026-26117-himds-privilege-escalation-rbac-abuse/
- MITRE ATT&CK T1078.004 — Valid Accounts: Cloud Accounts | https://attack.mitre.org/techniques/T1078/004/
