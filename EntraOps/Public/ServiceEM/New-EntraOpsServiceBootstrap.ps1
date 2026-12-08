<#
.SYNOPSIS
    Creates the necessary authorization structure for a new service

.DESCRIPTION
    Creates the foundation for handling authorization of a new service
    in alignment with the Microsoft Enterprise Access Model.

    If group creation, PIM policy setup or catalog registration fails, newly created groups that have
    not been registered are removed so the deployment can be retried. Existing, delegated and registered
    groups are kept. An inconclusive catalog lookup or failed cleanup keeps the affected groups and
    reports their IDs for manual recovery. The original provisioning error remains terminating.

    If the PIM for Groups eligible owner assignment (-GroupOwnership Eligible) fails, the remaining steps,
    including the Azure resource group, still run; the deployment then stops with that error. A re-run
    reuses the created objects and only adds the missing eligible owners.

    The returned report includes AssignmentRequests with the last observed request ID, state, status,
    target ID and access package ID. Requests still delivering or awaiting approval do not represent ready access.
    Displays progress and prints a completion summary to the information stream, identifying pending or failed
    access requests. Set $ProgressPreference = 'SilentlyContinue' to hide progress, and pass
    -InformationAction Ignore to hide the summary. The pipeline returns the report only.

.PARAMETER ServiceName
    The Name of the Service

.PARAMETER ServiceMembers
    The UserId (i.e., UPN) of the Service members
    Will default to the identity logged on to Graph

.PARAMETER GroupPrefix
    Prefix of the security group display names (e.g. "SG" for SG-<ServiceName>-WorkloadPlane-Users).
    A prefix ending with '-', '_' or '.' is used as is (e.g. "SG_" for SG_<ServiceName>-WorkloadPlane-Users).
    Defaults to EntraOpsConfig.ServiceEM.GroupPrefix, otherwise "SG"; an explicitly passed value wins.

.PARAMETER GroupNamingDelimiter
    Delimiter between name segments. Only "-" is supported: the ServiceEM cmdlets find the groups by
    their "-" delimited display name suffix (e.g. *-ControlPlane-Admins).

.PARAMETER RoleAssignableWorkloadPlaneAdmins
    Creates WorkloadPlane-Admins as role-assignable group. ControlPlane, ManagementPlane and CatalogPlane groups
    are always role-assignable, WorkloadPlane-Users never. Only applies when a group is created. Defaults to
    EntraOpsConfig.ServiceEM.RoleAssignableWorkloadPlaneAdmins; an explicitly passed value wins.

.PARAMETER WorkloadPlaneAdmin
    The UserId (i.e., UPN) of the Workload Plane Admin. Assigned to the admin access package
    (ManagementPlane-Admins, or WorkloadPlane-Admins if no ManagementPlane-Admins package exists) and to the
    CatalogPlane-Members access package. Defaults to the identity logged on to Graph only when -GroupOwnership
    is Eligible or Permanent.

.PARAMETER GroupOwnership
    Opt-in ownership of the WorkloadPlane groups (WorkloadPlane-Admins, WorkloadPlane-Users) for the
    WorkloadPlaneAdmin: "None" (default), "Eligible" (PIM for Groups eligible owner) or "Permanent" (owner set
    when the groups are created). Owners can add members directly, bypassing access package approvals and
    access reviews, so a warning is shown. ControlPlane, ManagementPlane and CatalogPlane groups never get an owner.

.PARAMETER ControlPlaneAdmins
    UserIds (i.e., UPNs) of the initial members of the per-service ControlPlane-Admins group (PerService model).
    Members are added permanently, or as PIM for Groups eligible members with -EnablePimForGroups.
    Without this parameter an Entra administrator adds the members in the portal.

.PARAMETER CatalogPlaneMembers
    UserIds (i.e., UPNs) assigned to the CatalogPlane-Members access package (in addition to the
    WorkloadPlaneAdmin). CatalogPlane-Members is the administrator group and requestor group of the catalog
    (WorkloadPlane-Admins and ManagementPlane-Admins) and can't be requested by non-members.

.PARAMETER AddWorkloadPlaneAdminToUsers
    Also assigns the Workload Plane Admin as a service member (WorkloadPlane-Members access package, or
    WorkloadPlane-Users in landing zones) in addition to the admin access package. Not set by default,
    so admin accounts don't get data-plane user access. Defaults to
    EntraOpsConfig.ServiceEM.AddWorkloadPlaneAdminToUsers; an explicitly passed value wins.

.PARAMETER EnablePimForGroups
    Recommended. Manages ControlPlane-Admins and ManagementPlane-Admins with PIM for Groups: their PIM
    activation policy is configured and their access packages grant an eligible instead of an active
    membership. Both groups hold permanent catalog roles (Catalog Owner, Access package assignment
    manager) that can't be PIM-protected otherwise. Eligible memberships through access packages
    require Microsoft Entra ID Governance or Microsoft Entra Suite licenses (a warning is shown).
    Not set by default.

.PARAMETER EnableWorkloadPlanePimForGroups
    Manages WorkloadPlane-Admins with PIM for Groups in the same way, e.g. for multi-activation scenarios
    (activate the group membership, then the PIM-eligible Azure roles of the group). The Azure roles of
    WorkloadPlane-Admins are already PIM-eligible, so this isn't needed by default. Requires Microsoft
    Entra ID Governance or Microsoft Entra Suite licenses (a warning is shown). Not set by default.

.PARAMETER CreateM365Group
    Creates the Microsoft 365 group "<ServiceName> Members" (the Unified roles of -ServiceRoles; they are
    ignored without this switch). The group is meant for the collaboration of the service team: a group
    mailbox and calendar for email and ChatOps notifications and, when SharePoint Online or Microsoft Teams
    is used, a SharePoint site or team as knowledge base. The group is added to every access package of the
    service, so all users assigned to an access package become members. It gets no PIM for Groups
    eligibilities or other access.
    Defaults to EntraOpsConfig.ServiceEM.CreateM365Group; an explicitly passed value wins.

.PARAMETER SkipAzureResourceGroup
    Set this flag to skip all Azure configuration (no resource group and no Azure role assignments)

.PARAMETER AzureScope
    Scope of the Azure role assignments. "ResourceGroup" (default) creates RG-<ServiceName> and assigns the
    roles on it. "Subscription" creates no resource group and assigns the same roles on the subscription
    (-SubscriptionId), including the PIM role settings for these roles on the subscription.

.PARAMETER AzureRegion
    Set this to the preferred Azure Region for the Resource Group. Required for -AzureScope ResourceGroup.

.PARAMETER SubscriptionId
    Subscription in which the Resource Group and its role assignments are created. Required unless
    -SkipAzureResourceGroup is set. Must belong to the tenant of the current Azure context; the
    previous Azure context is restored afterwards.

.PARAMETER SkipControlPlaneDelegation
    Skip creation of a new ControlPlane-Admins group and its Catalog Owner / Azure UAA delegation.
    Applied automatically when ControlPlaneDelegationGroupId is provided.

.PARAMETER SkipCatalogOwnerAssignment
    Do not assign the Catalog Owner role to ControlPlane-Admins (owned or delegated group). Without this
    switch, ControlPlane-Admins get a permanent (not PIM-protected) Catalog Owner assignment and can modify
    the catalog, its access packages and policies. Prefer an eligible Identity Governance Administrator
    assignment via PIM instead.

.PARAMETER SkipManagementPlaneDelegation
    Skip creation of a new ManagementPlane-Admins group and its delegation.
    Applied automatically when ManagementPlaneDelegationGroupId is provided.

.PARAMETER ControlPlaneDelegationGroupId
    Object ID of an existing role-assignable security group to use as ControlPlane-Admins instead of
    creating a new one; other groups are rejected before any object is created.
    When set, SkipControlPlaneDelegation is enforced automatically and the provided group is used for
    the Catalog Owner role assignment and the PIM-eligible Azure User Access Administrator role on the
    resource group.

.PARAMETER ManagementPlaneDelegationGroupId
    Object ID of an existing role-assignable security group to use as ManagementPlane-Admins instead of
    creating a new one; other groups are rejected before any object is created.
    When set, SkipManagementPlaneDelegation is enforced automatically and the provided group is used for
    the AP Assignment Manager catalog role, access package approval policies, and the PIM-eligible Azure
    Contributor role on the resource group.

.PARAMETER AdministratorGroupId
    Object ID of an existing Entra group to use as CatalogPlane-Members instead of creating a new one.
    When set, the CatalogPlane-Members role is removed from group creation and the provided group is
    injected as a synthetic entry. This group controls who can request elevated access packages and
    who reviews expiring assignments.
    Falls back to EntraOpsConfig.ServiceEM.AdministratorGroupId when not provided via landing zones.

.PARAMETER ServiceRoles
    Define the functional roles of the Service as an object with the columns
    accessLevel,name,groupType. Where accessLevel is the EAM plane classification (e.g., WorkloadPlane,
    ManagementPlane, ControlPlane, CatalogPlane) (an unset value is the default group), name is the functional
    purpose (e.g., Admins, Members, Users), and groupType is the Entra group type (e.g., Unified) (an unset
    value will default to a security group). The default value will create one unified members group
    (only with -CreateM365Group), the CatalogPlane-Members (administrator) group, one security user WorkloadPlane
    group, and three security admin groups (WorkloadPlane, ControlPlane, ManagementPlane).
    ManagementPlane-Members isn't supported (ignored with a warning); CatalogPlane-Members request
    ManagementPlane-Admins.

.PARAMETER logPrefix
    Defines the text to prepend for any verbose messages

.EXAMPLE
    New-EntraOpsServiceBootstrap -ServiceName "MyService" -AzureRegion "westeurope" `
        -SubscriptionId "<subscription-id>"

    Creates the full authorization structure for "MyService" with all default EAM groups, an Entra ID
    Entitlement Management catalog and access packages, and an Azure resource group in
    West Europe. The currently signed-in user is assigned as service member.

.EXAMPLE
    New-EntraOpsServiceBootstrap -ServiceName "MyService" -AzureRegion "westeurope" `
        -SubscriptionId "<subscription-id>" `
        -WorkloadPlaneAdmin "admin@contoso.com" -ServiceMembers @("alice@contoso.com","bob@contoso.com")

    Creates the authorization structure for "MyService" with an explicit workload plane admin and two members.
    The admin is also added as a member only with -AddWorkloadPlaneAdminToUsers.

.EXAMPLE
    New-EntraOpsServiceBootstrap -ServiceName "MyService" -AzureRegion "westeurope" `
        -SubscriptionId "<subscription-id>" -EnablePimForGroups

    Same as the first example, but ControlPlane-Admins and ManagementPlane-Admins are managed by PIM for
    Groups and their access packages grant eligible memberships.

.EXAMPLE
    New-EntraOpsServiceBootstrap -ServiceName "MyService" -SkipAzureResourceGroup

    Creates all Entra ID groups, catalog, and access packages without an Azure resource group.

.EXAMPLE
    New-EntraOpsServiceBootstrap -ServiceName "MyService" -AzureRegion "northeurope" `
        -SubscriptionId "<subscription-id>" `
        -ControlPlaneDelegationGroupId "00000000-0000-0000-0000-000000000001" `
        -ManagementPlaneDelegationGroupId "00000000-0000-0000-0000-000000000002"

    Creates the authorization structure reusing existing Entra groups as ControlPlane-Admins and
    ManagementPlane-Admins delegates instead of creating new ones. SkipControlPlaneDelegation and
    SkipManagementPlaneDelegation are enforced automatically.

.EXAMPLE
    $CustomRoles = @"
accessLevel,name,groupType
,Members,Unified
WorkloadPlane,Members,
WorkloadPlane,Admins,
ManagementPlane,Admins,
"@ | ConvertFrom-Csv

    New-EntraOpsServiceBootstrap -ServiceName "MyService" -AzureRegion "westeurope" `
        -SubscriptionId "<subscription-id>" -ServiceRoles $CustomRoles

    Creates the authorization structure with a reduced set of custom EAM roles instead of the
    default set. Useful for services that do not require CatalogPlane or ControlPlane groups.

#>
function New-EntraOpsServiceBootstrap {
    [OutputType([System.String])]
    [cmdletbinding()]
    param(
        [Parameter(Mandatory)]
        [string]$ServiceName,

        [string[]]$ServiceMembers,

        [string]$GroupPrefix = "SG",
        [ValidateSet('-')]
        [string]$GroupNamingDelimiter = "-",

        [switch]$RoleAssignableWorkloadPlaneAdmins,

        [AllowEmptyString()]
        [string]$WorkloadPlaneAdmin,

        [ValidateSet("None", "Eligible", "Permanent")]
        [string]$GroupOwnership = "None",

        [string[]]$ControlPlaneAdmins,

        [string[]]$CatalogPlaneMembers,

        [switch]$AddWorkloadPlaneAdminToUsers,

        [switch]$EnablePimForGroups,

        [switch]$EnableWorkloadPlanePimForGroups,

        [switch]$CreateM365Group,

        [switch]$SkipAzureResourceGroup,

        [ValidateSet("ResourceGroup", "Subscription")]
        [string]$AzureScope = "ResourceGroup",

        [switch]$SkipControlPlaneDelegation,

        [switch]$SkipCatalogOwnerAssignment,

        [switch]$SkipManagementPlaneDelegation,

        [ValidatePattern('^$|^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$')]
        [string]$ControlPlaneDelegationGroupId = "",

        [ValidatePattern('^$|^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$')]
        [string]$ManagementPlaneDelegationGroupId = "",

        [ValidatePattern('^$|^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$')]
        [string]$AdministratorGroupId = "",

        [string]$AzureRegion,

        [ValidatePattern('^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$')]
        [string]$SubscriptionId,

        [psobject[]]$ServiceRoles,

        [string]$logPrefix = "[$($MyInvocation.MyCommand)]"
    )

    begin {
        $progressActivity = $null
        $progressId = 47001

        # Defaults from the loaded EntraOpsConfig; explicit parameters take precedence
        $configRegion = [string](Get-EntraOpsServiceEMConfigValue -Path 'DefaultAzureRegion')
        if ([string]::IsNullOrWhiteSpace($AzureRegion) -and -not [string]::IsNullOrWhiteSpace($configRegion)) {
            $AzureRegion = $configRegion
            Write-Verbose "$logPrefix Using DefaultAzureRegion '$AzureRegion' from EntraOpsConfig"
        }
        foreach ($switchName in 'SkipCatalogOwnerAssignment', 'CreateM365Group', 'AddWorkloadPlaneAdminToUsers', 'RoleAssignableWorkloadPlaneAdmins') {
            if (-not $PSBoundParameters.ContainsKey($switchName) -and (Get-EntraOpsServiceEMConfigValue -Path $switchName) -eq $true) {
                Set-Variable -Name $switchName -Value ([switch]$true)
                Write-Verbose "$logPrefix Using $switchName from EntraOpsConfig"
            }
        }
        $configGroupPrefix = [string](Get-EntraOpsServiceEMConfigValue -Path 'GroupPrefix')
        if (-not $PSBoundParameters.ContainsKey('GroupPrefix') -and -not [string]::IsNullOrWhiteSpace($configGroupPrefix)) {
            $GroupPrefix = $configGroupPrefix
            Write-Verbose "$logPrefix Using GroupPrefix '$GroupPrefix' from EntraOpsConfig"
        }
        if ($GroupPrefix -notmatch '^[A-Za-z0-9][A-Za-z0-9_.-]*$') {
            throw "GroupPrefix '$GroupPrefix' is invalid. Use letters, digits, '_', '.' or '-' (e.g. 'SG')."
        }

        if (-not $SkipAzureResourceGroup -and $AzureScope -eq "ResourceGroup" -and [string]::IsNullOrWhiteSpace($AzureRegion)) {
            throw "Parameter -AzureRegion (or ServiceEM.DefaultAzureRegion) is required for -AzureScope ResourceGroup unless -SkipAzureResourceGroup is specified."
        }
        if (-not $SkipAzureResourceGroup) {
            if ([string]::IsNullOrWhiteSpace($SubscriptionId)) {
                throw "Parameter -SubscriptionId is required unless -SkipAzureResourceGroup is specified."
            }
            $currentAzTenantId = (Get-AzContext).Tenant.Id
            if ([string]::IsNullOrWhiteSpace($currentAzTenantId)) {
                throw "No Azure context found. Sign in with Connect-EntraOps before creating an Azure Resource Group."
            }
            # Fail before any Entra object is created if the subscription isn't accessible in the current tenant
            Get-AzSubscription -SubscriptionId $SubscriptionId -TenantId $currentAzTenantId -ErrorAction Stop | Out-Null
        }
        if (-not $SkipAzureResourceGroup -and $AzureScope -eq "ResourceGroup") {
            $regionValidationContext = Get-AzContext
            try {
                if ($regionValidationContext.Subscription.Id -ne $SubscriptionId) {
                    Set-AzContext -Subscription $SubscriptionId -Tenant $currentAzTenantId -ErrorAction Stop | Out-Null
                }
                $location = Get-AzLocation -ErrorAction Stop | Where-Object { $_.Location -eq $AzureRegion -or $_.DisplayName -eq $AzureRegion }
                if (-not $location) {
                    throw "Azure region '$AzureRegion' is not valid."
                }
                Write-Verbose "$logPrefix Validated Azure region '$AzureRegion'"
            } catch {
                throw "$logPrefix Azure region '$AzureRegion' is invalid or unavailable before provisioning begins: $($_.Exception.Message)"
            } finally {
                if ($regionValidationContext -and (Get-AzContext).Subscription.Id -ne $regionValidationContext.Subscription.Id) {
                    Set-AzContext -Context $regionValidationContext -ErrorAction SilentlyContinue | Out-Null
                }
            }
        }

        $report = @{
            ServiceName = $ServiceName
        }

        # Required lookups stop the deployment before any object is created
        $resolveDirectoryObject = {
            param([string]$Uri, [string]$Label)
            try {
                $directoryObject = Invoke-EntraOpsMsGraphQuery -Method GET -Uri $Uri -OutputType PSObject -ThrowOnFailure
            } catch {
                throw "Unable to resolve $Label ($Uri): $($_.Exception.Message)"
            }
            if (-not $directoryObject -or -not $directoryObject.Id) {
                throw "Unable to resolve $Label ($Uri): object not found"
            }
            $directoryObject
        }
        # Escape each identifier as one path segment: '#' in guest UPNs would start a URI fragment ('@' stays)
        $directoryObjectPath = {
            param([string]$Collection, [string]$Identifier)
            "/v1.0/$Collection/$([uri]::EscapeDataString([uri]::UnescapeDataString($Identifier.Trim())) -replace '%40', '@')"
        }

        if ($GroupOwnership -ne "None") {
            Write-Warning "$logPrefix -GroupOwnership $GroupOwnership makes the WorkloadPlaneAdmin owner of the WorkloadPlane groups. Owners can add members directly, bypassing access package approvals and access reviews."
        }
        $pimForGroupsSwitches = @(@('EnablePimForGroups', 'EnableWorkloadPlanePimForGroups') | Where-Object { (Get-Variable -Name $_ -ValueOnly).IsPresent })
        if ($pimForGroupsSwitches.Count -gt 0) {
            Write-Warning "$logPrefix -$($pimForGroupsSwitches -join ' and -'): eligible group memberships through access packages (PIM for Groups) are a Microsoft Entra ID Governance feature and require Microsoft Entra ID Governance or Microsoft Entra Suite licenses; Microsoft Entra ID P2 alone isn't sufficient. Users of these access packages must activate their membership with PIM for Groups."
        }

        #region WorkloadPlaneAdmin
        if ($GroupOwnership -ne "None" -or $PSBoundParameters.ContainsKey("WorkloadPlaneAdmin")) {
            Write-Verbose "$logPrefix Workload Plane Admin Graph API Lookup"
            if ($PSBoundParameters.ContainsKey("WorkloadPlaneAdmin")) {
                if ([string]::IsNullOrWhiteSpace($WorkloadPlaneAdmin)) {
                    throw "WorkloadPlaneAdmin was supplied but is empty. Specify a valid admin UPN, object ID, or OData URL."
                }

                Write-Verbose "$logPrefix WorkloadPlaneAdmin set, looking up $WorkloadPlaneAdmin"
                if ($WorkloadPlaneAdmin -match '^https://graph\.microsoft\.com/v1\.0/servicePrincipals/') {
                    $spId = $WorkloadPlaneAdmin -replace '^https://graph\.microsoft\.com/v1\.0/servicePrincipals/', ''
                    $graphOwner = & $resolveDirectoryObject (& $directoryObjectPath 'servicePrincipals' $spId) "WorkloadPlaneAdmin"
                    $owner = "https://graph.microsoft.com/v1.0/servicePrincipals/$($graphOwner.Id)"
                } elseif ($WorkloadPlaneAdmin -match '^https://graph\.microsoft\.com/v1\.0/users/') {
                    $userId = $WorkloadPlaneAdmin -replace '^https://graph\.microsoft\.com/v1\.0/users/', ''
                    $graphOwner = & $resolveDirectoryObject (& $directoryObjectPath 'users' $userId) "WorkloadPlaneAdmin"
                    $owner = "https://graph.microsoft.com/v1.0/users/$($graphOwner.Id)"
                } else {
                    # UPN or object ID
                    $graphOwner = & $resolveDirectoryObject (& $directoryObjectPath 'users' $WorkloadPlaneAdmin) "WorkloadPlaneAdmin"
                    $owner = "https://graph.microsoft.com/v1.0/users/$($graphOwner.Id)"
                }
            } else {
                $mgContext = Get-MgContext
                if ([string]::IsNullOrWhiteSpace($mgContext.Account) -or $mgContext.AuthType -eq "AppOnly") {
                    throw "WorkloadPlaneAdmin parameter is required when using service principal (AppOnly) authentication. Please specify -WorkloadPlaneAdmin with a user UPN (e.g., 'user@contoso.com') or user ID."
                }
                Write-Verbose "$logPrefix WorkloadPlaneAdmin not specified, looking up $($mgContext.Account)"
                $graphOwner = & $resolveDirectoryObject (& $directoryObjectPath 'users' $mgContext.Account) "WorkloadPlaneAdmin (signed-in user)"
                $owner = "https://graph.microsoft.com/v1.0/users/$($graphOwner.Id)"
            }
            Write-Verbose "$logPrefix Resolved workload plane admin as $owner"
        } else {
            Write-Verbose "$logPrefix Neither WorkloadPlaneAdmin nor GroupOwnership set; skipping WorkloadPlaneAdmin resolution"
            $graphOwner = $null
            $owner = $null
        }
        #endregion

        #region ServiceMembers
        Write-Verbose "$logPrefix Service Members Graph API Lookup"
        $graphMembers = @()
        if (-not $PSBoundParameters.ContainsKey("ServiceMembers")) {
            $mgContext = Get-MgContext
            if ([string]::IsNullOrWhiteSpace($mgContext.Account) -or $mgContext.AuthType -eq "AppOnly") {
                Write-Verbose "$logPrefix ServiceMembers not specified with AppOnly auth, defaulting to empty members list"
            } else {
                $graphMembers = @(& $resolveDirectoryObject (& $directoryObjectPath 'users' $mgContext.Account) "service member (signed-in user)")
            }
        } else {
            foreach ($serviceMember in $ServiceMembers) {
                $graphMembers += & $resolveDirectoryObject (& $directoryObjectPath 'users' $serviceMember) "service member"
            }
        }
        if ($graphOwner -and $graphOwner.Id -notin $graphMembers.Id -and $AddWorkloadPlaneAdminToUsers) {
            Write-Verbose "$logPrefix Adding workload plane admin $($graphOwner.Id) to the service members (-AddWorkloadPlaneAdminToUsers)"
            $graphMembers += $graphOwner
        }
        $graphCatalogMembers = @(foreach ($catalogMember in $CatalogPlaneMembers) {
                & $resolveDirectoryObject (& $directoryObjectPath 'users' $catalogMember) "CatalogPlane member"
            })
        $graphControlPlaneAdmins = @(foreach ($controlPlaneAdmin in $ControlPlaneAdmins) {
                & $resolveDirectoryObject (& $directoryObjectPath 'users' $controlPlaneAdmin) "ControlPlane admin"
            })
        #endregion

        #region Delegated groups
        # Synthetic entries match the downstream filter patterns (*-ControlPlane-Admins, ...); IsDelegated keeps them out of the catalog and PIM
        $delegatedGroups = @(foreach ($delegation in @(
                    @{ Id = $ControlPlaneDelegationGroupId; Name = 'ControlPlane-Admins'; RequireRoleAssignable = $true },
                    @{ Id = $ManagementPlaneDelegationGroupId; Name = 'ManagementPlane-Admins'; RequireRoleAssignable = $true },
                    @{ Id = $AdministratorGroupId; Name = 'CatalogPlane-Members'; RequireRoleAssignable = $false })) {
                if ([string]::IsNullOrWhiteSpace($delegation.Id)) { continue }
                $delegatedGroup = & $resolveDirectoryObject "/v1.0/groups/$($delegation.Id)?`$select=id,displayName,isAssignableToRole,securityEnabled" "delegated $($delegation.Name) group"
                # Membership of a group that isn't role-assignable can be managed by less privileged administrators
                $isRoleAssignable = $delegatedGroup.IsAssignableToRole -eq $true -and $delegatedGroup.SecurityEnabled -eq $true
                if ($delegation.RequireRoleAssignable -and -not $isRoleAssignable) {
                    throw "Delegated $($delegation.Name) group '$($delegatedGroup.DisplayName)' ($($delegatedGroup.Id)) isn't a role-assignable security group. Use a role-assignable security group; no object was created."
                }
                if (-not $delegation.RequireRoleAssignable) {
                    if ($delegatedGroup.SecurityEnabled -ne $true) {
                        throw "Delegated $($delegation.Name) group '$($delegatedGroup.DisplayName)' ($($delegatedGroup.Id)) isn't a security group. Use a security group for AdministratorGroupId; no object was created."
                    }
                    if (-not $isRoleAssignable) {
                        Write-Warning "$logPrefix Delegated $($delegation.Name) group '$($delegatedGroup.DisplayName)' ($($delegatedGroup.Id)) isn't role-assignable: Groups Administrators and group owners can change its members, who can request the administrator access packages of this landing zone. Use a role-assignable security group for AdministratorGroupId."
                    }
                }
                Write-Verbose "$logPrefix Delegated $($delegation.Name): $($delegatedGroup.DisplayName) ($($delegatedGroup.Id))"
                [PSCustomObject]@{
                    Id          = $delegatedGroup.Id
                    DisplayName = "$(if ($GroupPrefix -match '[-_.]$') { $GroupPrefix } else { "$GroupPrefix$GroupNamingDelimiter" })$ServiceName$GroupNamingDelimiter$($delegation.Name -replace '-', $GroupNamingDelimiter)"
                    IsDelegated = $true
                }
            })
        #endregion

        #region ServiceRoles
        Write-Verbose "$logPrefix Service Roles validation"
        if (-not $PSBoundParameters.ContainsKey("ServiceRoles")) {
            $ServiceRoles = @"
accessLevel,name,groupType
,Members,Unified
CatalogPlane,Members,
WorkloadPlane,Users,
WorkloadPlane,Admins,
ControlPlane,Admins,
ManagementPlane,Admins,
"@| ConvertFrom-Csv
        } else {
            if (($ServiceRoles | Measure-Object).Count -lt 1) {
                throw "`$ServiceRoles was supplied, but did not have any objects defined"
            }

            foreach ($ServiceRole in $ServiceRoles) {
                if (@("Users", "Admins", "Members") -inotcontains $ServiceRole.name) {
                    throw "$($ServiceRole.name) is not in accepted values of 'Users', 'Admins', or 'Members'"
                }
                if (@("WorkloadPlane", "ControlPlane", "ManagementPlane", "CatalogPlane", "") -inotcontains $ServiceRole.accessLevel) {
                    throw "$($ServiceRole.accessLevel) is not in accepted values of 'WorkloadPlane', 'ControlPlane', 'ManagementPlane', 'CatalogPlane', or ''"
                }
                if (@("Unified", "Security", "") -inotcontains $ServiceRole.groupType) {
                    throw "$($ServiceRole.groupType) is not in accepted values of 'Unified', 'Security' or '' (security group)"
                }
                if ($ServiceRole.name -ieq "Users" -and $ServiceRole.accessLevel -ine "WorkloadPlane") {
                    throw "Users should only be for WorkloadPlane access"
                }
            }
            if ($ServiceRoles | Where-Object { $_.accessLevel -eq "ManagementPlane" -and $_.name -eq "Members" }) {
                Write-Warning "$logPrefix ManagementPlane-Members isn't supported and is ignored; CatalogPlane-Members (the administrator group) request ManagementPlane-Admins."
                $ServiceRoles = @($ServiceRoles | Where-Object { -not ($_.accessLevel -eq "ManagementPlane" -and $_.name -eq "Members") })
            }
        }
        #endregion

        #region Delegation
        # Auto-apply skip flags when delegation Group IDs are provided so that no new groups are created
        # for those planes; the external groups will be injected into $ServiceGroups after group creation.
        if (-not [string]::IsNullOrWhiteSpace($ControlPlaneDelegationGroupId)) {
            Write-Verbose "$logPrefix ControlPlaneDelegationGroupId provided — enforcing SkipControlPlaneDelegation"
            $SkipControlPlaneDelegation = $true
        }
        if (-not [string]::IsNullOrWhiteSpace($ManagementPlaneDelegationGroupId)) {
            Write-Verbose "$logPrefix ManagementPlaneDelegationGroupId provided — enforcing SkipManagementPlaneDelegation"
            $SkipManagementPlaneDelegation = $true
        }

        $SkipAdministratorGroupCreation = $false
        if (-not [string]::IsNullOrWhiteSpace($AdministratorGroupId)) {
            Write-Verbose "$logPrefix AdministratorGroupId provided — skipping CatalogPlane-Members creation"
            $SkipAdministratorGroupCreation = $true

            # Without WorkloadPlane-Members/ManagementPlane-Admins the Workload Plane Policy only allows members of AdministratorGroupId
            $hasRole = { param($level, $name) [bool]($ServiceRoles | Where-Object { $_.accessLevel -eq $level -and $_.name -eq $name }) }
            $adminScopedToAdministratorGroup = (& $hasRole 'WorkloadPlane' 'Admins') -and -not (& $hasRole 'WorkloadPlane' 'Members') -and
                ($SkipManagementPlaneDelegation -or -not (& $hasRole 'ManagementPlane' 'Admins'))
            if ($adminScopedToAdministratorGroup -and $graphOwner -and $graphOwner.Id) {
                Write-Verbose "$logPrefix Checking that workload plane admin $($graphOwner.Id) is a member of AdministratorGroupId $AdministratorGroupId"
                $checkBody = @{ groupIds = @($AdministratorGroupId) } | ConvertTo-Json
                $memberOf = @(Invoke-EntraOpsMsGraphQuery -Method POST -Uri "/v1.0/directoryObjects/$($graphOwner.Id)/checkMemberGroups" -Body $checkBody -OutputType PSObject -DisableCache -ThrowOnFailure)
                if ($AdministratorGroupId -notin $memberOf) {
                    throw "Workload plane admin '$($graphOwner.Id)' is not a member of the administrator group '$AdministratorGroupId' (CatalogPlane-Members). The Workload Plane Policy (requests for WorkloadPlane-Admins) only allows members of this group. Add the admin to the group or choose another -WorkloadPlaneAdmin."
                }
            }
        }
        #endregion
    }

    process {
        $progressActivity = "Provisioning ServiceEM: $ServiceName"
        Write-Progress -Id $progressId -Activity $progressActivity -Status 'Preparing service roles'

        Write-Verbose "$logPrefix Beginning Bootstrap"

        Write-Verbose "$logPrefix Removing Control Plane Delegation roles if specified"
        if ($SkipControlPlaneDelegation) {
            $filteredRoles = @()
            foreach ($role in $ServiceRoles) {
                if (-not ($role.name -eq "Admins" -and $role.accessLevel -eq "ControlPlane")) {
                    $filteredRoles += $role
                }
            }
            $ServiceRoles = $filteredRoles
        }

        Write-Verbose "$logPrefix Removing Management Plane Admin roles if delegated"
        if ($SkipManagementPlaneDelegation) {
            $filteredRoles = @()
            foreach ($role in $ServiceRoles) {
                if (-not ($role.name -eq "Admins" -and $role.accessLevel -eq "ManagementPlane")) {
                    $filteredRoles += $role
                }
            }
            $ServiceRoles = $filteredRoles
        }

        Write-Verbose "$logPrefix Removing CatalogPlane-Members role if AdministratorGroupId is provided"
        if ($SkipAdministratorGroupCreation) {
            $filteredRoles = @()
            foreach ($role in $ServiceRoles) {
                if (-not ($role.name -eq "Members" -and $role.accessLevel -eq "CatalogPlane")) {
                    $filteredRoles += $role
                }
            }
            $ServiceRoles = $filteredRoles
        }

        if (-not $CreateM365Group) {
            Write-Verbose "$logPrefix Microsoft 365 group not requested (-CreateM365Group not set), removing Unified roles"
            $ServiceRoles = @($ServiceRoles | Where-Object { $_.groupType -ne "Unified" })
        }
        if (($ServiceRoles | Measure-Object).Count -eq 0) {
            Write-Verbose "$logPrefix No groups left to create for $ServiceName (all roles delegated or skipped), skipping this scope"
            Write-Host "$logPrefix No per-service resources to provision for '$ServiceName'."
            return $report
        }

        # Only IDs returned by successful creation in this attempt qualify for early failure cleanup.
        # Registered groups stay available for retry; existing and delegated groups are never removed.
        $CreatedGroupIds = [System.Collections.Generic.List[string]]::new()
        $RegisteredGroupIds = [System.Collections.Generic.List[string]]::new()
        $RegistrationCatalogId = $null
        try {
            Write-Progress -Id $progressId -Activity $progressActivity -Status 'Creating or reusing service groups'
            Write-Verbose "$logPrefix Processing Roles to Groups"
            $ServiceEntraGroupOptions = @{
                ServiceName             = $ServiceName
                CreatedGroupIds         = $CreatedGroupIds
                ServiceRoles            = $ServiceRoles
                GroupPrefix             = $GroupPrefix
                GroupNamingDelimiter    = $GroupNamingDelimiter
                RoleAssignableWorkloadPlaneAdmins = $RoleAssignableWorkloadPlaneAdmins
            }
            if ($GroupOwnership -eq "Permanent" -and -not [string]::IsNullOrWhiteSpace($owner)) {
                $ServiceEntraGroupOptions.WorkloadPlaneAdmin = $owner
            }
            # Cast to [object[]] so PSCustomObject synthetic delegated entries can be appended
            # with +=. New-EntraOpsServiceEntraGroup returns typed MicrosoftGraphGroup objects;
            # PowerShell cannot use += to append a PSCustomObject to a typed array.
            [object[]]$ServiceGroups = New-EntraOpsServiceEntraGroup @ServiceEntraGroupOptions
            if (-not $CreateM365Group) {
                # The group lookup also returns a Microsoft 365 group created by a run with -CreateM365Group
                [object[]]$ServiceGroups = @($ServiceGroups | Where-Object { $_.GroupTypes -notcontains "Unified" })
            }

            $ServiceGroups += $delegatedGroups

            $report.Groups = $ServiceGroups
            Write-Verbose "$logPrefix Service Groups IDs: $($report.Groups.Id|ConvertTo-Json -Compress)"

            # Owned (non-delegated) groups are the ones actually created by this landing zone.
            # Delegated groups are injected for downstream filter patterns but must not be added to
            # the catalog or assigned to access packages as resources.
            $ownedGroups = @($ServiceGroups | Where-Object { -not $_.IsDelegated })
            $pimGroups = @($ownedGroups | Where-Object {
                    ($EnablePimForGroups -and ($_.DisplayName -like "*-ControlPlane-Admins" -or $_.DisplayName -like "*-ManagementPlane-Admins")) -or
                    ($EnableWorkloadPlanePimForGroups -and $_.DisplayName -like "*-WorkloadPlane-Admins")
                })

            # Before the catalog step, so the catalog offers the Eligible Member role of these groups
            if ($pimGroups.Count -gt 0) {
                Write-Progress -Id $progressId -Activity $progressActivity -Status 'Configuring PIM for Groups'
                Write-Verbose "$logPrefix Processing PIM for Groups policies"
                $report.PimPolicies = New-EntraOpsServicePIMPolicy -ServiceGroups $pimGroups -ServiceName $ServiceName
                Write-Verbose "$logPrefix Service PIM Policy IDs: $($report.PimPolicies.Id|ConvertTo-Json -Compress)"
            }

            Write-Progress -Id $progressId -Activity $progressActivity -Status 'Configuring the service catalog'
            Write-Verbose "$logPrefix Processing Catalog"
            $ServiceEMCatalogOptions = @{
                ServiceName = $ServiceName
            }
            $ServiceEMCatalog = New-EntraOpsServiceEMCatalog @ServiceEMCatalogOptions
            $report.Catalog = $ServiceEMCatalog
            Write-Verbose "$logPrefix Service Catalog ID: $($report.Catalog.Id)"

            Write-Progress -Id $progressId -Activity $progressActivity -Status 'Registering catalog resources'
            Write-Verbose "$logPrefix Processing Catalog Resources"
            $ServiceEMCatalogResourceOptions = @{
                RegisteredGroupIds = $RegisteredGroupIds
                ServiceGroups    = $ownedGroups
                ServiceCatalogId = $ServiceEMCatalog.Id
            }
            $RegistrationCatalogId = $ServiceEMCatalog.Id
            $ServiceEMCatalogResources = New-EntraOpsServiceEMCatalogResource @ServiceEMCatalogResourceOptions
            $report.CatalogResources = $ServiceEMCatalogResources
            Write-Verbose "$logPrefix Service Catalog Resource IDs: $($report.CatalogResources.Id|ConvertTo-Json -Compress)"

        } catch {
            $ProvisioningError = $_
            try {
                Undo-EntraOpsServiceEMUnregisteredGroup -CreatedGroupIds $CreatedGroupIds.ToArray() `
                    -RegisteredGroupIds $RegisteredGroupIds.ToArray() -ServiceCatalogId $RegistrationCatalogId -logPrefix $logPrefix
            } finally {
                throw $ProvisioningError
            }
        }

        # Classify only after registration succeeds, so early cleanup leaves no classification file entries.
        $report.WorkloadClassification = Set-EntraOpsServiceEMWorkloadClassification -ServiceGroups $ownedGroups -ServiceName $ServiceName -PimManagedWorkloadPlaneAdmins:$EnableWorkloadPlanePimForGroups -logPrefix $logPrefix

        Write-Progress -Id $progressId -Activity $progressActivity -Status 'Configuring catalog permissions'
        Write-Verbose "$logPrefix Processing Catalog Role Assignments"
        $ServiceEMCatalogResourceRolesOptions = @{
            ServiceCatalogId           = $ServiceEMCatalog.Id
            # Pass all groups (including delegated) so delegated ControlPlane/ManagementPlane groups
            # can be matched by their synthetic DisplayName for catalog role assignment.
            ServiceGroups              = $ServiceGroups
            # When a delegation group ID is provided, SkipControlPlaneDelegation was auto-set to suppress
            # group creation but the Owner catalog role must still be assigned to the delegated group.
            SkipControlPlaneDelegation = ($SkipControlPlaneDelegation -and [string]::IsNullOrWhiteSpace($ControlPlaneDelegationGroupId))
            SkipCatalogOwnerAssignment = $SkipCatalogOwnerAssignment
        }
        $ServiceEMCatalogResourceRoles = New-EntraOpsServiceEMCatalogResourceRole @ServiceEMCatalogResourceRolesOptions
        $report.CatalogResourceRoles = $ServiceEMCatalogResourceRoles
        Write-Verbose "$logPrefix Service Catalog Resource Role IDs: $($report.CatalogResourceRoles.Id|ConvertTo-Json -Compress)"

        Write-Progress -Id $progressId -Activity $progressActivity -Status 'Configuring access packages'
        Write-Verbose "$logPrefix Processing Access Packages"
        $ServiceEMAccessPackagesOptions = @{
            ServiceName      = $ServiceName
            ServiceCatalogId = $ServiceEMCatalog.Id
            ServiceRoles     = $ServiceRoles
        }
        $ServiceEMAccessPackages = New-EntraOpsServiceEMAccessPackage @ServiceEMAccessPackagesOptions
        # Guard: when all roles are Unified or delegated (e.g. Sub scope in Centralized model),
        # no access packages are created. PowerShell returns $null for an empty typed array from a
        # function, so normalise to an empty array here and skip all package-dependent steps.
        if (-not $ServiceEMAccessPackages) { $ServiceEMAccessPackages = @() }
        $report.AccessPackages = $ServiceEMAccessPackages
        Write-Verbose "$logPrefix Service Access Package IDs: $($report.AccessPackages.Id|ConvertTo-Json -Compress)"

        if (($ServiceEMAccessPackages | Measure-Object).Count -gt 0) {
            Write-Verbose "$logPrefix Processing assignment of Entra Groups to Access Packages"
            $ServiceEMAccessPackageResourceAssignmentOptions = @{
                ServicePackages         = $ServiceEMAccessPackages
                # Only pass owned groups — delegated groups are not catalog resources and would break matching
                ServiceGroups           = $ownedGroups
                ServiceCatalogResources = $ServiceEMCatalogResources
                ServiceCatalogId        = $ServiceEMCatalog.Id
                ServiceName             = $ServiceName
                GroupPrefix             = $GroupPrefix
                GroupNamingDelimiter    = $GroupNamingDelimiter
                EligibleMemberGroupIds  = @($pimGroups | ForEach-Object { $_.Id })
            }
            $ServiceEMAccessPackageResourceRoleScopes = New-EntraOpsServiceEMAccessPackageResourceAssignment @ServiceEMAccessPackageResourceAssignmentOptions
            $report.AccessPackageResourceRoleScopes = $ServiceEMAccessPackageResourceRoleScopes
            Write-Verbose "$logPrefix Service Access Package Resource Role Scopes: $($report.AccessPackageResourceRoleScopes.Id|ConvertTo-Json -Compress)"

            Write-Progress -Id $progressId -Activity $progressActivity -Status 'Configuring access policies'
            Write-Verbose "$logPrefix Processing access package policy assignment"
            $ServiceEMAssignmentPolicyOptions = @{
                ServiceCatalogId = $ServiceEMCatalog.Id
                ServicePackages  = $ServiceEMAccessPackages
                ServiceGroups    = $ServiceGroups
                ServiceName      = $ServiceName
            }
            # specificDirectoryUsers targets only support users, not service principals
            if ($graphOwner -and $graphOwner.Id -and $owner -like 'https://graph.microsoft.com/v1.0/users/*') {
                $ServiceEMAssignmentPolicyOptions.WorkloadPlaneAdminId = $graphOwner.Id
            }
            $ServiceEMAssignmentPolicies = New-EntraOpsServiceEMAssignmentPolicy @ServiceEMAssignmentPolicyOptions
            $report.AssignmentPolicies = $ServiceEMAssignmentPolicies
            
            if ($ServiceEMAssignmentPolicies -and ($ServiceEMAssignmentPolicies | Measure-Object).Count -gt 0) {
                Write-Verbose "$logPrefix Service Access Package Assignment Policy IDs: $($report.AssignmentPolicies.Id|ConvertTo-Json -Compress)"

                Write-Progress -Id $progressId -Activity $progressActivity -Status 'Assigning initial access'
                Write-Verbose "$logPrefix Processing access package assignments"
                $assignmentRequestStatuses = [System.Collections.Generic.List[object]]::new()
                $ServiceEMAssignmentOptions = @{
                    AssignmentRequestStatuses = $assignmentRequestStatuses
                    ServiceCatalogId          = $ServiceEMCatalog.Id
                    ServiceMembers            = $graphMembers
                    WorkloadPlaneAdmin       = $graphOwner
                    CatalogPlaneMembers       = $graphCatalogMembers
                    ServiceAssignmentPolicies = $ServiceEMAssignmentPolicies
                    ServicePackages           = $ServiceEMAccessPackages
                }
                $ServiceEMAssignments = New-EntraOpsServiceEMAssignment @ServiceEMAssignmentOptions
                $report.Assignments = $ServiceEMAssignments
                $report.AssignmentRequests = @($assignmentRequestStatuses.ToArray())
                Write-Verbose "$logPrefix Service Access Package Assignment IDs: $($report.Assignments.Id|ConvertTo-Json -Compress)"
            } else {
                Write-Verbose "$logPrefix No assignment policies created — skipping access package assignments"
            }
        } else {
            Write-Verbose "$logPrefix No access packages to configure — skipping resource assignment, policies, and member assignments"
        }

        $DeferredPimAssignmentError = $null
        if ($GroupOwnership -eq "Eligible") {
            Write-Progress -Id $progressId -Activity $progressActivity -Status 'Assigning eligible owners'
            Write-Verbose "$logPrefix Processing PIM for Groups eligible owners"
            $ServicePIMAssignmentOptions = @{
                ServiceGroups         = $ownedGroups
                EnableOwnerAssignment = $true
            }
            if ($graphOwner -and $graphOwner.Id) {
                $ServicePIMAssignmentOptions.WorkloadPlaneAdminPrincipalId = $graphOwner.Id
            }
            # The remaining steps don't depend on the eligible owners; a persistent failure here (e.g. a
            # missing permission) must not keep every run from creating the Azure resource group.
            try {
                $report.PimForGroupsAssignments = New-EntraOpsServicePIMAssignment @ServicePIMAssignmentOptions
                Write-Verbose "$logPrefix Service PIM for Groups assignment IDs: $($report.PimForGroupsAssignments.Id|ConvertTo-Json -Compress)"
            } catch {
                $DeferredPimAssignmentError = $_
                Write-Warning "$logPrefix The PIM for Groups eligible owner assignment failed. The remaining steps continue; the deployment then stops with this error: $($_.Exception.Message)"
            }
        }

        if (-not $SkipAzureResourceGroup) {
            Write-Progress -Id $progressId -Activity $progressActivity -Status 'Configuring Azure resources and permissions'
            Write-Verbose "$logPrefix Processing Azure Container"
            $ServiceAZContainerOptions = @{
                ServiceName                = $ServiceName
                ServiceGroups              = $ServiceGroups
                AzureScope                 = $AzureScope
                Location                   = $AzureRegion
                SkipControlPlaneDelegation = ($SkipControlPlaneDelegation -and [string]::IsNullOrWhiteSpace($ControlPlaneDelegationGroupId))
            }
            $previousAzContext = Get-AzContext
            try {
                if ($previousAzContext.Subscription.Id -ne $SubscriptionId) {
                    Write-Verbose "$logPrefix Switching Azure context to subscription $SubscriptionId"
                    Set-AzContext -Subscription $SubscriptionId -Tenant $previousAzContext.Tenant.Id -ErrorAction Stop | Out-Null
                }
                $ServiceAzContainer = New-EntraOpsServiceAZContainer @ServiceAZContainerOptions
            } finally {
                if ($previousAzContext -and (Get-AzContext).Subscription.Id -ne $previousAzContext.Subscription.Id) {
                    Write-Verbose "$logPrefix Restoring Azure context to subscription $($previousAzContext.Subscription.Id)"
                    Set-AzContext -Context $previousAzContext -ErrorAction SilentlyContinue | Out-Null
                }
            }
            $report.AzContainer = $ServiceAzContainer
            Write-Verbose "$logPrefix Service Az Container ID: $($report.AzContainer.ResourceId|ConvertTo-Json -Compress)"
        }

        $ControlPlaneAdminFailures = [System.Collections.Generic.List[string]]::new()
        if ($graphControlPlaneAdmins.Count -gt 0) {
            $controlPlaneGroup = $ownedGroups | Where-Object { $_.DisplayName -like "*-ControlPlane-Admins" } | Select-Object -First 1
            if (-not $controlPlaneGroup) {
                Write-Warning "$logPrefix No per-service ControlPlane-Admins group in $ServiceName (delegated or not created); -ControlPlaneAdmins is ignored"
            } else {
                $eligibleMembership = [bool]$EnablePimForGroups
                $report.ControlPlaneAdminAssignments = @(foreach ($controlPlaneAdmin in $graphControlPlaneAdmins) {
                        try {
                            # -ThrowOnFailure on the lookups: a failed lookup must not look like "not assigned yet"
                            if ($eligibleMembership) {
                                $existing = @(Invoke-EntraOpsMsGraphQuery -Method GET -Uri "/v1.0/identityGovernance/privilegedAccess/group/eligibilitySchedules?`$filter=groupId eq '$($controlPlaneGroup.Id)' and principalId eq '$($controlPlaneAdmin.Id)'" -OutputType PSObject -DisableCache -ThrowOnFailure | Where-Object { $_ -and $_.AccessId -eq 'member' })
                                if ($existing.Count -gt 0) {
                                    Write-Verbose "$logPrefix $($controlPlaneAdmin.Id) is already an eligible member of $($controlPlaneGroup.DisplayName)"
                                    continue
                                }
                                Write-Verbose "$logPrefix Making $($controlPlaneAdmin.Id) an eligible member of $($controlPlaneGroup.DisplayName)"
                                $eligibilityBody = @{
                                    accessId     = "member"
                                    principalId  = $controlPlaneAdmin.Id
                                    groupId      = $controlPlaneGroup.Id
                                    action       = "AdminAssign"
                                    scheduleInfo = @{
                                        startDateTime = (Get-Date).AddHours(-1).ToString("o")
                                        expiration    = @{ type = "noExpiration" }
                                    }
                                }
                                Invoke-EntraOpsMsGraphQuery -Method POST -Uri "/v1.0/identityGovernance/privilegedAccess/group/eligibilityScheduleRequests" -Body ($eligibilityBody | ConvertTo-Json -Depth 10) -OutputType PSObject -ThrowOnFailure
                            } else {
                                $existing = @(Invoke-EntraOpsMsGraphQuery -Method GET -Uri "/v1.0/groups/$($controlPlaneGroup.Id)/members?`$select=id" -OutputType PSObject -DisableCache -ThrowOnFailure)
                                if (@($existing | ForEach-Object { $_.Id }) -contains $controlPlaneAdmin.Id) {
                                    Write-Verbose "$logPrefix $($controlPlaneAdmin.Id) is already a member of $($controlPlaneGroup.DisplayName)"
                                    continue
                                }
                                Write-Verbose "$logPrefix Adding $($controlPlaneAdmin.Id) as member of $($controlPlaneGroup.DisplayName)"
                                $memberBody = @{ "@odata.id" = "https://graph.microsoft.com/v1.0/directoryObjects/$($controlPlaneAdmin.Id)" } | ConvertTo-Json
                                Invoke-EntraOpsMsGraphQuery -Method POST -Uri "/v1.0/groups/$($controlPlaneGroup.Id)/members/`$ref" -Body $memberBody -OutputType PSObject -ThrowOnFailure | Out-Null
                                [pscustomobject]@{ GroupId = $controlPlaneGroup.Id; PrincipalId = $controlPlaneAdmin.Id; AccessId = 'member' }
                            }
                        } catch {
                            Write-Warning "$logPrefix Failed to add ControlPlane admin $($controlPlaneAdmin.Id) to $($controlPlaneGroup.DisplayName): $($_.Exception.Message)"
                            $ControlPlaneAdminFailures.Add("$($controlPlaneAdmin.Id): $($_.Exception.Message)")
                        }
                    })
            }
        }

        if ($null -ne $DeferredPimAssignmentError) {
            throw $DeferredPimAssignmentError
        }
        # Like the eligible owners: the other steps are completed, then the deployment fails instead of reporting success
        if ($ControlPlaneAdminFailures.Count -gt 0) {
            throw "$logPrefix Failed to add $($ControlPlaneAdminFailures.Count) ControlPlane admin(s) to the ControlPlane-Admins group of '$ServiceName': $($ControlPlaneAdminFailures -join '; ')"
        }

        $pendingAccess = @($report.AssignmentRequests | Where-Object { $_ -and $_.State -notin @('delivered', 'partiallyDelivered', 'deliveryFailed', 'denied', 'canceled') }).Count
        $accessNeedsAttention = @($report.AssignmentRequests | Where-Object { $_ -and $_.State -in @('partiallyDelivered', 'deliveryFailed', 'denied', 'canceled') }).Count
        if ($pendingAccess -gt 0 -or $accessNeedsAttention -gt 0) {
            Write-Host "$logPrefix Provisioning steps completed for '$ServiceName'; $pendingAccess access request(s) pending, $accessNeedsAttention need attention. Access is not ready for those requests; inspect AssignmentRequests in the returned report."
        } else {
            Write-Host "$logPrefix Provisioning completed for '$ServiceName'."
        }
        return $report
    }

    clean {
        if ($progressActivity) { Write-Progress -Id $progressId -Activity $progressActivity -Completed }
    }
}
