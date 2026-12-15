---
id: graph-change-notifications-data-exfiltration
name: Microsoft Graph Change Notifications (Rich Notifications) data exfiltration
basedOn: Thomas Elling (NetSPI) | https://www.netspi.com/blog/technical-blog/cloud-pentesting/leveraging-microsoft-graph-api-change-notifications-for-data-exfiltration/
severity: High
targetTier: ManagementPlane
---

## Summary
Microsoft Graph Change Notifications (`POST /subscriptions`) support **Rich Notifications** (`includeResourceData: true`), which instruct Microsoft Graph infrastructure to push encrypted resource payloads directly to an external HTTPS webhook whenever targeted objects are created, updated, or deleted. A compromised service principal with application permissions such as `Chat.Read.All` or `Mail.Read` can subscribe to tenant-wide Teams messages (`/chats/getAllMessages`) or mailboxes, while a compromised user token obtained via pre-consented Microsoft first-party (FOCI) applications can subscribe to `/me/chats/getAllMessages` and `/me/messages` (`bodyPreview`). Once registered, exfiltration occurs directly from Microsoft Graph with no further attacker polling, and the Entra Admin Portal provides no UI blade to list active subscriptions (tenant-wide enumeration requires Global Administrator with `Subscription.Read.All` via `Get-MgSubscription`, and delivery telemetry requires monitoring `MicrosoftGraphActivityLogs` and `GraphNotificationsActivityLogs`).

## Prerequisite
Control of a service principal consented with Microsoft Graph application permissions for mail or Teams chat (`Chat.Read.All`, `Chat.ReadWrite.All`, `Mail.Read`, `Mail.ReadWrite`), or a compromised user session/refresh token with delegated `Chat.Read` / `Mail.Read` scopes, plus an attacker-controlled HTTPS webhook endpoint and RSA encryption certificate.

## Steps
1. Deploy an HTTPS webhook endpoint (for example an Azure Function or external server) configured to respond to Microsoft Graph subscription validation tokens and decrypt Rich Notification payloads using a matching private key.
2. Authenticate as the compromised service principal (app-only) or user (delegated via a FOCI client such as Microsoft Office) to obtain a Microsoft Graph access token.
3. Submit `POST https://graph.microsoft.com/v1.0/subscriptions` (or `/beta/subscriptions`) with `includeResourceData: true`, an `encryptionCertificate`, `notificationUrl`, and a target resource such as `/chats/getAllMessages` (app-only tenant-wide) or `/me/messages` / `/me/chats/getAllMessages` (user-scoped).
4. Receive and decrypt real-time Teams messages and Outlook email previews pushed directly from Microsoft Graph, renewing the subscription before expiration via `PATCH /subscriptions/{id}`.

## Permissions
- Microsoft Graph | Chat.Read.All | Application
- Microsoft Graph | Chat.ReadWrite.All | Application
- Microsoft Graph | Mail.Read | Application
- Microsoft Graph | Mail.ReadWrite | Application
- Microsoft Graph | Chat.Read | Delegated
- Microsoft Graph | Mail.Read | Delegated

## References
- Thomas Elling (NetSPI) — You've Got (Graph) Mail: Leveraging Microsoft Graph API Change Notifications for Data Exfiltration | https://www.netspi.com/blog/technical-blog/cloud-pentesting/leveraging-microsoft-graph-api-change-notifications-for-data-exfiltration/
- Microsoft Learn — Set up change notifications that include resource data | https://learn.microsoft.com/graph/change-notifications-with-resource-data
- Microsoft Learn — List subscriptions (Microsoft Graph) | https://learn.microsoft.com/graph/api/subscription-list
- MITRE ATT&CK T1114.002 — Email Collection: Remote Email Collection | https://attack.mitre.org/techniques/T1114/002/
