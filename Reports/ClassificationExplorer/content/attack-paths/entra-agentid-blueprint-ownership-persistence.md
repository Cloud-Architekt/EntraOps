---
id: entra-agentid-blueprint-ownership-persistence
name: Agent ID Developer persistent blueprint ownership and cross-plane pivot
basedOn: SpecterOps & Entra Security | https://specterops.io/blog/2026/07/28/introducing-attack-path-management-for-entra-agents-in-bloodhound-enterprise/
severity: High
targetTier: ControlPlane
---

## Summary
The `Agent ID Developer` role (granting `microsoft.directory/agentIdentityBlueprints/createAsOwner`) and the `AgentIdentityBlueprint.Create` Microsoft Graph permission automatically add the creator as a persistent **owner** of every Agent Identity Blueprint and Blueprint Principal they create. Even after a time-bound PIM elevation expires or the directory role is revoked, the blueprint owner retains direct object-level control to add credentials to the blueprint and impersonate any child agent identity via the `fmi_path` token exchange. Because child agent identities are Entra service principals that can be granted Entra roles, Microsoft Graph permissions, or Azure RBAC assignments (such as Key Vault or AI Foundry access), compromising a blueprint owner or developer account creates a persistent cross-plane attack path into Azure and Entra Control Plane resources. (Organizations should also audit historical service principal ownerships if `Agent ID Administrator` was assigned prior to Microsoft's April 2026 patch for Silverfort's non-agent service principal ownership flaw, as previously added owners and credentials persist.)

## Prerequisite
Ownership of an Agent Identity Blueprint whose child agent identities hold privileged Entra, Graph, or Azure RBAC permissions — obtained either via `Agent ID Developer` (`createAsOwner`), `Agent ID Administrator`, or `AgentIdentityBlueprint.Create`.

## Steps
1. Identify an Agent Identity Blueprint owned by a compromised developer or workload identity (retained persistently even after PIM role deactivation), or create a blueprint as `Agent ID Developer` that later spawns privileged child agent identities.
2. Add a client secret or federated credential to the owned Agent Identity Blueprint using direct object ownership.
3. Enumerate child agent identities spawned from the blueprint and inspect their Entra directory roles, Graph permissions, and Azure RBAC assignments (for example Azure Key Vault, AI Foundry, or subscription Contributor/Owner roles).
4. Execute the `fmi_path` token exchange to obtain an app-only token as a privileged child agent identity and pivot into Entra ID or Azure Control Plane resources.

## Actions
- EntraID | microsoft.directory/agentIdentityBlueprints/createAsOwner

## Roles
- EntraID | Agent ID Developer
- EntraID | Agent ID Administrator

## Permissions
- Microsoft Graph | AgentIdentityBlueprint.Create | Application
- Microsoft Graph | AgentIdentityBlueprint.Create | Delegated

## References
- SpecterOps — Introducing Attack Path Management for Entra Agents in BloodHound Enterprise | https://specterops.io/blog/2026/07/28/introducing-attack-path-management-for-entra-agents-in-bloodhound-enterprise/
- Entra Security — Agent Identities: Attack and Defense Playbook for Microsoft Entra | https://www.entrasecurity.com/AgentIdentities
- Cloud Security Alliance — Entra Agent ID Administrator Flaw: Service Principal Takeover (Silverfort / patched April 2026) | https://labs.cloudsecurityalliance.org/research/csa-research-note-entra-agent-id-admin-takeover-20260428-csa/
- MITRE ATT&CK T1098.001 — Additional Cloud Credentials | https://attack.mitre.org/techniques/T1098/001/
