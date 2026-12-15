---
id: idgov-lifecycle-workflow-access-package-escalation
name: Lifecycle Workflows on-demand task abuse for access package escalation
basedOn: Katie Knowles (Datadog Security Labs) | https://securitylabs.datadoghq.com/articles/entra-access-packages-part-2-escalations/
severity: High
targetTier: ControlPlane
---

## Summary
Although Microsoft Entra Lifecycle Workflows restrict direct modification of role-assignable groups and privileged users, a Lifecycle Workflows Administrator — or a service principal holding `LifecycleWorkflows.ReadWrite.All` or `LifecycleWorkflows-Workflow.ReadWrite.All` — can create and run on-demand workflows that add a controlled non-privileged user to a non-role-assignable security group (`Add user to groups`) or modify basic user attributes (`Update user attributes`). If an Entitlement Management access package policy grants eligibility to that non-role-assignable group or to a dynamic group matching those attributes (without manual approval), the attacker gains indirect eligibility and self-requests the access package to inherit a privileged Entra role, role-assignable group membership, or Azure RBAC assignment.

## Prerequisite
The Lifecycle Workflows Administrator directory role, a custom role with `microsoft.directory/lifecycleWorkflows/workflows/allProperties/allTasks`, or control of a service principal consented with `LifecycleWorkflows.ReadWrite.All` or `LifecycleWorkflows-Workflow.ReadWrite.All`, combined with an auto-approved access package whose policy relies on a non-role-assignable or dynamic group.

## Steps
1. Enumerate Entitlement Management access packages that provision privileged access (such as a role-assignable group with Global Administrator, or a sensitive directory role like Exchange Administrator) and whose policy grants eligibility to a non-role-assignable security group or a dynamic group based on basic user attributes.
2. As Lifecycle Workflows Administrator (or with an app-only Graph token), create a lifecycle workflow configured with either the **Add user to groups** task targeting the eligible non-role-assignable group, or the **Update user attributes** task to match the eligible dynamic group's filter.
3. Run the lifecycle workflow on demand against a controlled, currently unprivileged user account.
4. Authenticate as the newly eligible user to the My Access portal and request the target access package to receive its privileged group membership or directory role.

## Actions
- EntraID | microsoft.directory/lifecycleWorkflows/workflows/allProperties/allTasks

## Roles
- EntraID | Lifecycle Workflows Administrator

## Permissions
- Microsoft Graph | LifecycleWorkflows.ReadWrite.All | Application
- Microsoft Graph | LifecycleWorkflows.ReadWrite.All | Delegated
- Microsoft Graph | LifecycleWorkflows-Workflow.ReadWrite.All | Application
- Microsoft Graph | LifecycleWorkflows-Workflow.ReadWrite.All | Delegated

## References
- Katie Knowles (Datadog Security Labs) — Age of Entitlement: Attacking Entra's access packages (Part 2) | https://securitylabs.datadoghq.com/articles/entra-access-packages-part-2-escalations/
- Katie Knowles (Datadog Security Labs) — Age of Entitlement: Securing Entra's access packages (Part 3) | https://securitylabs.datadoghq.com/articles/entra-access-packages-part-3-security/
- Microsoft Learn — Lifecycle workflow tasks | https://learn.microsoft.com/entra/id-governance/lifecycle-workflow-tasks
- MITRE ATT&CK T1098.004 — Account Manipulation: Cloud Groups | https://attack.mitre.org/techniques/T1098/004/
