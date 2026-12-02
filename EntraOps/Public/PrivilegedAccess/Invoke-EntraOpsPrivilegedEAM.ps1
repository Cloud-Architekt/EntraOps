<#
.SYNOPSIS
    Run EntraOps Privileged EAM classification with an optional configuration file.

.DESCRIPTION
    Entry point that resolves tenant identity from an already-authenticated
    AzContext and MgGraph context, sets up all required global variables, downloads the
    latest classification templates from the AzurePrivilegedIAM repository, computes the
    Control Plane scope, runs Save-EntraOpsPrivilegedEAMJson, and cleans up every
    intermediate file so that only the PrivilegedEAM JSON output remains.

    Reuses the configuration loaded by Connect-EntraOps. Otherwise, looks for EntraOpsConfig.json
    in the current folder, then the EntraOps working folder. Use -ConfigFilePath to select a file
    explicitly. Command parameters override configuration values. Without a configuration, defaults apply.
    When an automatically found configuration contains AlternateObjectTierLevelAttributes filter
    expressions, a warning is written before the run because these expressions execute as PowerShell
    code. Pass trusted configuration files with -ConfigFilePath.
    The Azure and Microsoft Graph contexts must belong to the same tenant, with or without a configuration.

    Prerequisites:
    - PowerShell 7.4+ with the EntraOps module loaded.
    - An active Az context (Connect-AzAccount).
    - An active Microsoft Graph context (Connect-MgGraph).

    No EntraOpsConfig.json, no Classification folder, and no tenant-specific files are
    required beforehand. All temporary artefacts are removed after the run, except for the
    overwrite files (Classification_RoleActionOverwrites.json, Classification_RoleDefinitionOverwrites.json,
    Classification_ApiPermissionOverwrites.json and their _<Tag> variants) in the tenant-specific
    Classification folder: these are tenant customization files that
    can be authored/maintained outside of this cmdlet (e.g. via the ClassificationExplorer
    "Customize Overwrites" view, or manually) and are always preserved if present. Use
    -KeepClassificationFiles to keep all classification files for the reporting apps.
    This cmdlet disconnects from Azure and Microsoft Graph during teardown, unless -KeepConnection is
    used. Reconnect before generating reports with live Microsoft Graph enrichment, or disable the
    reporting object lookups.

.PARAMETER RbacSystems
    RBAC systems to classify. Defaults to Azure, EntraID, IdentityGovernance,
    DeviceManagement, and ResourceApps when no configuration supplies RbacSystems.

.PARAMETER PrivilegedObjectClassificationSource
    Source for Control Plane scope determination passed to
    Update-EntraOpsClassificationControlPlaneScope. Uses the configuration value when present.
    Otherwise defaults to "All", combining any existing
    EntraOps EAM export with live Azure Resource Graph and Exposure Management sources.

.PARAMETER ClassificationParameterScope
    Which RBAC systems receive a parameterised classification file before the run.
    Filtered automatically to the intersection with $RbacSystems. Default is
    EntraID, DeviceManagement, and Azure when no configuration supplies ClassificationParameterScope.

.PARAMETER ExportFolder
    Destination folder for PrivilegedEAM JSON output. Defaults to
    the session output folder when reusing a loaded configuration, otherwise <EntraOpsBaseFolder>/PrivilegedEAM/.

.PARAMETER ConfigFilePath
    Path to an EntraOps configuration file. Takes precedence over the configuration loaded by Connect-EntraOps.

.PARAMETER KeepClassificationFiles
    Keep the downloaded classification templates and the generated tenant-specific classification
    files instead of removing them after the run, e.g. so New-EntraOpsReportingData can show the
    classification that was used for the export in the Classification Explorer.
    Controls cleanup only, independently of the choice to reuse or refresh templates.

.PARAMETER ExistingClassificationAction
    When tenant classification files exist, Prompt (default) asks whether to Reuse local templates
    (default choice) or Regenerate using refreshed templates. This prompt is independent of -KeepClassificationFiles.
    Reuse preserves existing templates and downloads only missing templates. Regenerate refreshes templates.
    Both choices rebuild tenant classifications and Control Plane scope reasoning for the selected scope
    through Update-EntraOpsClassificationControlPlaneScope, using the preserved tenant overwrite files.
    Pass Reuse or Regenerate explicitly for unattended runs to avoid prompting.

.PARAMETER ControlPlaneScopeAction
    Refresh (default) updates the Control Plane scope and the tenant classification files from the current
    tenant (Azure Resource Graph, Exposure Management and the previous Privileged EAM export). Reuse keeps the
    scope of an earlier run (ScopeReasoning_ControlPlane.json and the tenant classification files of
    -ClassificationParameterScope) and skips the update and the first-run bootstrap: faster and comparable with
    the earlier run, but changes of the tenant since then (new privileged objects, devices or managed identity
    hosts) aren't in the scope. Prompt asks when such a scope exists and shows its age. Without a complete scope
    of an earlier run, or when the templates are downloaded again (-ExistingClassificationAction Regenerate), the
    scope is refreshed.

.PARAMETER KeepConnection
    Keep the Azure and Microsoft Graph connections and the EntraOps cache after the run instead of
    disconnecting, e.g. to generate the reports in the same session (Invoke-EntraOpsAssessment).
    Run Disconnect-EntraOps afterwards.

.EXAMPLE
    Run EntraOps with all defaults from an already-authenticated session.
    Invoke-EntraOpsPrivilegedEAM

.EXAMPLE
    Run EntraOps and generate the reporting apps from the export and its classification files.
    Invoke-EntraOpsPrivilegedEAM -KeepClassificationFiles -ExistingClassificationAction Reuse
    Connect-EntraOps -AuthenticationType UserInteractive -TenantName 'contoso.onmicrosoft.com'
    New-EntraOpsReportingData
    Disconnect-EntraOps

.EXAMPLE
    Run for EntraID and Azure only, sourcing Control Plane objects from Azure Resource Graph.
    Invoke-EntraOpsPrivilegedEAM -RbacSystems @("EntraID","Azure") -PrivilegedObjectClassificationSource "PrivilegedRolesFromAzGraph"

.EXAMPLE
    Save output to a custom folder.
    Invoke-EntraOpsPrivilegedEAM -ExportFolder "C:\Output\PrivilegedEAM"

.EXAMPLE
    Use the configuration loaded by Connect-EntraOps and rebuild tenant classifications from existing templates.
    Connect-EntraOps -TenantName 'contoso.onmicrosoft.com' -ConfigFilePath './EntraOpsConfig.json'
    Invoke-EntraOpsPrivilegedEAM -KeepClassificationFiles -ExistingClassificationAction Reuse
#>
function Invoke-EntraOpsPrivilegedEAM {

    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $false)]
        [ValidateSet("Azure", "EntraID", "IdentityGovernance", "DeviceManagement", "ResourceApps", "Defender")]
        [Array]$RbacSystems = @("Azure", "EntraID", "IdentityGovernance", "DeviceManagement", "ResourceApps")
        ,
        [Parameter(Mandatory = $false)]
        [ValidateSet("All", "EntraOps", "PrivilegedObjectIds", "PrivilegedRolesFromAzGraph", "PrivilegedEdgesFromExposureManagement")]
        [string[]]$PrivilegedObjectClassificationSource = "All"
        ,
        [Parameter(Mandatory = $false)]
        [ValidateSet("EntraID", "DeviceManagement", "Azure", "Defender", "IdentityGovernance", "ResourceApps")]
        [Array]$ClassificationParameterScope = @("EntraID", "DeviceManagement", "Azure")
        ,
        [Parameter(Mandatory = $false)]
        [System.String]$ExportFolder
        ,
        [Parameter(Mandatory = $false)]
        [switch]$KeepClassificationFiles
        ,
        [Parameter(Mandatory = $false)]
        [System.String]$ConfigFilePath
        ,
        [Parameter(Mandatory = $false)]
        [ValidateSet('Prompt', 'Reuse', 'Regenerate')]
        [string]$ExistingClassificationAction = 'Prompt'
        ,
        [Parameter(Mandatory = $false)]
        [ValidateSet('Prompt', 'Refresh', 'Reuse')]
        [string]$ControlPlaneScopeAction = 'Refresh'
        ,
        [Parameter(Mandatory = $false)]
        [switch]$KeepConnection
    )

    $ErrorActionPreference = "Stop"
    $Activity = "Invoke-EntraOpsPrivilegedEAM"

    # Tracks which paths were created by this cmdlet so only those are cleaned up.
    $CreatedPaths = [System.Collections.Generic.List[string]]::new()
    # Names of classification templates this run actually downloaded into a pre-existing Templates folder.
    # Stays empty unless the download phase completes, so teardown can never delete user-supplied templates.
    $DownloadedTemplates = [System.Collections.Generic.List[string]]::new()

    # Helper: create a directory only if it does not already exist; record it for cleanup.
    function New-EntraOpsDirectory {
        param (
            [string]$Path,
            [System.Collections.Generic.List[string]]$Track
        )
        if (-not (Test-Path -LiteralPath $Path)) {
            New-Item -ItemType Directory -Path $Path -Force | Out-Null
            $Track.Add($Path)
        }
    }

    try {
        $SessionConfig = Get-Variable -Name EntraOpsConfig -Scope Global -ValueOnly -ErrorAction SilentlyContinue
        $UseSessionConfig = -not $ConfigFilePath -and $null -ne $SessionConfig
        $RunConfig = $null
        $ResolvedConfigPath = $null
        if ($UseSessionConfig) {
            $RunConfig = $SessionConfig
            $ResolvedConfigPath = $__EntraOpsSession['ConfigFilePath']
        } else {
            $ConfigAutoDiscovered = -not $ConfigFilePath
            if (-not $ConfigFilePath) {
                $ConfigFilePath = @(
                    Join-Path (Get-Location -PSProvider FileSystem).ProviderPath 'EntraOpsConfig.json'
                    if (-not [string]::IsNullOrWhiteSpace($EntraOpsBaseFolder)) { Join-Path $EntraOpsBaseFolder 'EntraOpsConfig.json' }
                ) | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
                # Connect-EntraOps skipped this file (another tenant, or not valid JSON): the defaults apply here too.
                $SkippedConfigFilePath = [string]$__EntraOpsSession['SkippedConfigFilePath']
                if ($ConfigFilePath -and $SkippedConfigFilePath -and (Resolve-Path -LiteralPath $ConfigFilePath).ProviderPath -eq (Resolve-Path -LiteralPath $SkippedConfigFilePath -ErrorAction SilentlyContinue).ProviderPath) {
                    Write-Host "  Config File  : $ConfigFilePath is not used (skipped by Connect-EntraOps)." -ForegroundColor Yellow
                    $ConfigFilePath = $null
                }
            }
            if ($ConfigFilePath) {
                $ResolvedConfigPath = (Resolve-Path -LiteralPath $ConfigFilePath -ErrorAction Stop).ProviderPath
                $RunConfig = Get-Content -LiteralPath $ResolvedConfigPath -Raw | ConvertFrom-Json -Depth 100 -AsHashtable -NoEnumerate
                if ($RunConfig -isnot [System.Collections.IDictionary]) {
                    throw "Configuration file '$ResolvedConfigPath' must contain a JSON object."
                }
                # Warn before any AlternateObjectTierLevelAttributes filter can run: an automatically
                # discovered file (e.g. in a cloned or downloaded folder) was not explicitly chosen as trusted.
                $AlternateConfig = $RunConfig.AlternateObjectTierLevelAttributes
                $HasAlternateFilters = $null -ne $AlternateConfig -and @(foreach ($ObjectType in 'User', 'ServicePrincipal', 'Group') {
                        if (Test-EntraOpsAlternateObjectTierLevelEnabled -ObjectType $ObjectType -AlternateObjectTierLevelAttributes $AlternateConfig) {
                            foreach ($TierName in 'ControlPlane', 'ManagementPlane', 'WorkloadPlane', 'UserAccess') {
                                if (-not [string]::IsNullOrWhiteSpace([string]$AlternateConfig.$ObjectType.$TierName)) { $TierName }
                            }
                        }
                    }).Count -gt 0
                if ($ConfigAutoDiscovered -and $HasAlternateFilters) {
                    Write-Warning "Automatically loaded configuration '$ResolvedConfigPath' contains AlternateObjectTierLevelAttributes filter expressions. These expressions are executed as PowerShell code with your current sessions. Only run with configuration files you trust, and pass trusted files explicitly with -ConfigFilePath."
                }
            }
        }
        $HasConfiguration = $null -ne $RunConfig
        if ($HasConfiguration) {
            if (-not $PSBoundParameters.ContainsKey('RbacSystems') -and $RunConfig.RbacSystems) {
                $RbacSystems = $RunConfig.RbacSystems
            }
            if (-not $PSBoundParameters.ContainsKey('PrivilegedObjectClassificationSource') -and $RunConfig.AutomatedControlPlaneScopeUpdate.PrivilegedObjectClassificationSource) {
                $PrivilegedObjectClassificationSource = $RunConfig.AutomatedControlPlaneScopeUpdate.PrivilegedObjectClassificationSource
            }
            if (-not $PSBoundParameters.ContainsKey('ClassificationParameterScope') -and $null -ne $RunConfig.AutomatedControlPlaneScopeUpdate.ClassificationParameterScope) {
                $ClassificationParameterScope = $RunConfig.AutomatedControlPlaneScopeUpdate.ClassificationParameterScope
            }
        }

        # Called by Invoke-EntraOpsAssessment: its progress area and checklist show the stages of this run (templates,
        # Control Plane scope, analysis, second pass), so the banner, the numbered phases and the progress record of
        # this cmdlet are left out. Set-EntraOpsAssessmentStep does nothing without an assessment.
        $Tracked = $null -ne $script:EntraOpsAssessmentTracker
        $WritePhase = {
            param([int]$Number, [string]$Text, [int]$Percent)
            if ($Tracked) {
                Write-Host "    $Text" -ForegroundColor DarkCyan
            } else {
                Write-Progress -Activity $Activity -Status "Phase $Number/7: $Text" -PercentComplete $Percent
                if ($Number -gt 1) { Write-Host "" }
                Write-Host "  [$Number/7] $Text" -ForegroundColor Cyan
            }
        }

        # ── Banner ────────────────────────────────────────────────────────────────
        $RunMode = if ($HasConfiguration) { 'Configured Run' } else { 'Zero-Config Run' }
        if ($Tracked) {
            Write-Host "  RBAC systems   : $($RbacSystems -join ', ')" -ForegroundColor Gray
            Write-Host "  CP source      : $($PrivilegedObjectClassificationSource -join ', ')" -ForegroundColor Gray
        } else {
            Write-Host ""
            Write-Host "═══════════════════════════════════════════════════════════════════════════════" -ForegroundColor Cyan
            Write-Host "  Invoke-EntraOpsPrivilegedEAM  —  $RunMode" -ForegroundColor Cyan
            if ($HasConfiguration) {
                $ConfigSource = if ($ResolvedConfigPath) { $ResolvedConfigPath } else { 'In-memory session configuration (source file path unavailable)' }
                Write-Host "  Config File  : $ConfigSource" -ForegroundColor Yellow
            }
            Write-Host "  RBAC Systems : $($RbacSystems -join ', ')" -ForegroundColor Cyan
            Write-Host "  CP Source    : $($PrivilegedObjectClassificationSource -join ', ')" -ForegroundColor Cyan
            Write-Host "═══════════════════════════════════════════════════════════════════════════════" -ForegroundColor Cyan
            Write-Host ""
        }

        # ── Phase 1: Validate authentication ─────────────────────────────────────
        & $WritePhase 1 'Validating authentication contexts...' 2

        $AzContext = Get-AzContext -ErrorAction SilentlyContinue
        if (-not $AzContext -or [string]::IsNullOrEmpty($AzContext.Tenant.Id)) {
            throw "No active Azure context found. Establish an Azure context by running Connect-AzAccount or run Connect-EntraOps before invoking this cmdlet."
        }

        $MgContext = Get-MgContext -ErrorAction SilentlyContinue
        if (-not $MgContext -or [string]::IsNullOrEmpty($MgContext.TenantId)) {
            throw "No active Microsoft Graph context found. Establish an Microsoft Graph context by running Connect-MgGraph or run Connect-EntraOps before invoking this cmdlet."
        }

        Write-Host "       Azure  : $($AzContext.Account.Id) @ tenant $($AzContext.Tenant.Id)" -ForegroundColor Gray
        Write-Host "       Graph  : $($MgContext.Account) @ tenant $($MgContext.TenantId)" -ForegroundColor Gray
        Write-Host "       Status : OK" -ForegroundColor Green

        # ── Phase 2: Resolve tenant identity ─────────────────────────────────────
        & $WritePhase 2 'Resolving tenant identity...' 8

        $TenantId = $AzContext.Tenant.Id
        if ([string]::IsNullOrEmpty($TenantId)) {
            $TenantId = $MgContext.TenantId
        }
        if ($HasConfiguration -and $RunConfig.TenantId -and $RunConfig.TenantId -ne $TenantId) {
            throw "Configuration tenant '$($RunConfig.TenantId)' does not match the active Azure tenant '$TenantId'. Connect-EntraOps to the configured tenant before running."
        }
        if ($MgContext.TenantId -ne $TenantId) {
            $ReconnectTarget = if ($HasConfiguration) { 'the configured tenant' } else { 'the same tenant in both contexts' }
            throw "Microsoft Graph tenant '$($MgContext.TenantId)' does not match the active Azure tenant '$TenantId'. Reconnect to $ReconnectTarget before running."
        }

        # Keep the configured tenant name so an alternate verified domain does not select a different
        # classification folder. Configurations without an ID must match a verified tenant domain.
        $TenantName = if ($HasConfiguration) { $RunConfig.TenantName }
        if ($TenantName -and -not $RunConfig.TenantId) {
            $TenantDetails = Get-AzTenant -TenantId $TenantId -ErrorAction Stop
            if ($TenantName -notin $TenantDetails.Domains) {
                throw "Configuration TenantName '$TenantName' does not match the active Azure tenant '$TenantId'."
            }
        }
        if ([string]::IsNullOrEmpty($TenantName)) {
            try {
                $TenantDetails = Get-AzTenant -TenantId $TenantId -ErrorAction Stop
                $TenantName = $TenantDetails.Domains[0]
            } catch {
                Write-Warning "Get-AzTenant failed ($($_.Exception.Message)). Falling back to Microsoft Graph organization endpoint..."
            }
        }

        # Fallback: Microsoft Graph /organization
        if ([string]::IsNullOrEmpty($TenantName)) {
            try {
                $OrgResponse = Invoke-MgGraphRequest -Uri "v1.0/organization?`$select=verifiedDomains" -OutputType PSObject -ErrorAction Stop
                $TenantName = ($OrgResponse.value[0].verifiedDomains |
                    Where-Object { $_.isDefault -eq $true } |
                    Select-Object -ExpandProperty name -First 1)
            } catch {
                throw "Unable to determine TenantName from Azure or Microsoft Graph context: $($_.Exception.Message)"
            }
        }

        if ([string]::IsNullOrEmpty($TenantName)) {
            throw "TenantName could not be resolved. Check that Get-AzTenant or Microsoft Graph /organization is accessible."
        }

        Write-Host "       TenantId   : $TenantId" -ForegroundColor Gray
        Write-Host "       TenantName : $TenantName" -ForegroundColor Gray
        Write-Host "       Status     : OK" -ForegroundColor Green

        # ── Phase 3: Initialise environment ──────────────────────────────────────
        & $WritePhase 3 'Initialising environment and global variables...' 14

        if ([string]::IsNullOrEmpty($EntraOpsBaseFolder)) {
            throw "EntraOpsBaseFolder is not set. Ensure the EntraOps module is properly imported."
        }

        # Reuse configured session folders; standalone runs use the single-tenant layout.
        New-Variable -Name TenantIdContext            -Value $TenantId   -Scope Global -Force
        New-Variable -Name TenantNameContext          -Value $TenantName -Scope Global -Force
        # Same "<base>/Classification" form as Connect-EntraOps; Join-Path would emit '\' on Windows.
        $ClassificationRoot = if ($UseSessionConfig -and -not [string]::IsNullOrWhiteSpace($DefaultFolderClassification)) {
            $DefaultFolderClassification
        } else { "$EntraOpsBaseFolder/Classification" }
        New-Variable -Name DefaultFolderClassification -Value $ClassificationRoot -Scope Global -Force
        New-Variable -Name XdrAvdHuntingAccess         -Value (($MgContext.Scopes) -contains "ThreatHunting.Read.All") -Scope Global -Force
        if ($null -ne $MgContext) { $__EntraOpsSession['GroupOriginTenantInfoAccess'] = [bool](($MgContext.Scopes) -contains 'Group-XTenantIdentitySync.Read.All') }
        # Default the query mode only when Connect-EntraOps has not set it yet, so a previously
        # chosen -UseInvokeRestMethodOnly session setting is preserved
        if (-not $__EntraOpsSession.ContainsKey('UseInvokeRestMethodOnly')) {
            $__EntraOpsSession['UseInvokeRestMethodOnly'] = [bool]$RunConfig.UseInvokeRestMethodOnly
        }
        $ManagingTenantId = if ($HasConfiguration) { [string]$RunConfig.ManagingTenantId } else { '' }
        $ManagingTenantName = if ($HasConfiguration) { [string]$RunConfig.ManagingTenantName } else { '' }
        New-Variable -Name ManagingTenantIdContext      -Value $ManagingTenantId -Scope Global -Force
        New-Variable -Name ManagingTenantNameContext    -Value $ManagingTenantName -Scope Global -Force

        $ResolvedExportFolder = if ($PSBoundParameters.ContainsKey('ExportFolder') -and -not [string]::IsNullOrEmpty($ExportFolder)) {
            $ExportFolder
        } elseif ($UseSessionConfig -and -not [string]::IsNullOrWhiteSpace($DefaultFolderClassifiedEam)) {
            $DefaultFolderClassifiedEam
        } else {
            "$EntraOpsBaseFolder/PrivilegedEAM"
        }
        New-Variable -Name DefaultFolderClassifiedEam -Value $ResolvedExportFolder -Scope Global -Force

        # Phase 5 can consume a previous EAM export, but a zero-config first run has no such files yet.
        # Remember that state before creating the output directory so Phase 6 can bootstrap scope reasoning
        # once from the fresh export without imposing a second pass on normal subsequent runs.
        # ALL selected systems must have a prior export: a partial folder (e.g. only EntraID.json, no
        # Azure/ResourceApps data driving managed-identity tiering) still needs the bootstrap pass.
        $HadExistingEamData = @($RbacSystems | Where-Object {
                Test-Path -LiteralPath (Join-Path $ResolvedExportFolder $_ "$_.json") -PathType Leaf
            }).Count -eq @($RbacSystems).Count
        # The export folder isn't separated by tenant: an export of another tenant (shared working folder) must not
        # define this tenant's Control Plane scope. It has objects, but none of this tenant (only objects of a governing
        # tenant have another ObjectTenantId).
        $ForeignEamSystems = @(foreach ($System in $RbacSystems) {
                $EamFile = Join-Path $ResolvedExportFolder $System "$System.json"
                if (-not (Test-Path -LiteralPath $EamFile -PathType Leaf)) { continue }
                $ExportTenantIds = try { @(@(Get-Content -LiteralPath $EamFile -Raw | ConvertFrom-Json).ObjectTenantId | Where-Object { $_ } | Select-Object -Unique) } catch { @() }
                if ($ExportTenantIds.Count -gt 0 -and $ExportTenantIds -notcontains $TenantId) { $System }
            })
        if ($ForeignEamSystems.Count -gt 0) {
            Write-Warning "The Privileged EAM export in $ResolvedExportFolder ($($ForeignEamSystems -join ', ')) belongs to another tenant than $TenantId. It isn't used for the Control Plane scope and is replaced by the export of this run. Use a working folder per tenant."
            $HadExistingEamData = $false
        }

        # Build a minimal default EntraOpsConfig in memory (no config file required)
        $DefaultEntraOpsConfig = @{
            TenantId                         = $TenantId
            TenantName                       = $TenantName
            RbacSystems                      = $RbacSystems
            AzureRbacClassification          = @{
                ClassifyConstrainedDelegationAlwaysAsControlPlane = $false
                UnresolvedRoleDefinitionFallbackTier              = "Unclassified"
                DeletedPrincipalAssignmentHandling                = "Filter"
            }
            AutomatedClassificationUpdate    = @{
                Classifications = @(
                    "AadResources", "AadResources.Param", "ApiPermissions",
                    "Azure", "Azure.Param",
                    "Defender",
                    "DeviceManagement", "DeviceManagement.Param",
                    "IdentityGovernance"
                )
            }
            AutomatedControlPlaneScopeUpdate = @{
                PrivilegedObjectClassificationSource = @($PrivilegedObjectClassificationSource)
                EntraOpsScopes                       = $RbacSystems
                AzureHighPrivilegedRoles             = @("Owner", "Role Based Access Control Administrator", "User Access Administrator")
                # "/" covers elevateAccess-scoped assignments; the management group path covers the
                # tenant root management group (the real highest hierarchy in ARM).
                AzureHighPrivilegedScopes            = @("/", "/providers/microsoft.management/managementgroups/$TenantId")
                ExposureCriticalityLevel             = "<1"
            }
            CustomSecurityAttributes         = @{
                PrivilegedUserAttribute             = "privilegedUser"
                PrivilegedUserPawAttribute          = "associatedSecureAdminWorkstation"
                PrivilegedServicePrincipalAttribute = "privilegedWorkloadIdentity"
                UserWorkAccountAttribute            = "associatedWorkAccount"
            }
        }
        if (-not $HasConfiguration) { $RunConfig = $DefaultEntraOpsConfig }
        New-Variable -Name EntraOpsConfig -Value $RunConfig -Scope Global -Force
        if ($ResolvedConfigPath) { $__EntraOpsSession['ConfigFilePath'] = $ResolvedConfigPath }
        New-Variable -Name EntraOpsIncludeObjectDetails -Value ([bool]$RunConfig.ConsoleOutput.IncludeObjectDetails) -Scope Global -Force

        # Construct canonical paths used throughout this run
        $ClassificationTemplates = Join-Path $ClassificationRoot "Templates"
        $ClassificationTenant = Join-Path $ClassificationRoot $TenantName

        $ExistingTenantFiles = @(if (Test-Path -LiteralPath $ClassificationTenant -PathType Container) {
            Get-ChildItem -LiteralPath $ClassificationTenant -Filter 'Classification_*.json' -File
        })
        $ReuseExistingTemplates = $ExistingClassificationAction -eq 'Reuse'
        if ($ExistingClassificationAction -eq 'Prompt' -and $ExistingTenantFiles.Count -gt 0) {
            Write-Host "       Found $($ExistingTenantFiles.Count) classification file(s) for '$TenantName' in $ClassificationTenant" -ForegroundColor Yellow
            Write-Host "       Reuse keeps local templates. Regenerate downloads the latest templates. Both choices refresh tenant classifications and Control Plane scopes using the preserved tenant overwrite files." -ForegroundColor Yellow
            do {
                try {
                    $Answer = Read-Host 'Reuse local classification templates or regenerate using the latest templates? [R] Reuse (default) / [G] Regenerate'
                } catch {
                    throw "Unable to prompt for existing classification files. Pass -ExistingClassificationAction Reuse or Regenerate for unattended runs. $($_.Exception.Message)"
                }
                $Answer = ([string]$Answer).Trim()
                $ValidAnswer = $Answer -in @('', 'R', 'Reuse', 'G', 'Regenerate')
                if (-not $ValidAnswer) { Write-Host '       Enter R to reuse or G to regenerate.' -ForegroundColor Yellow }
            } until ($ValidAnswer)
            $ReuseExistingTemplates = $Answer -in @('', 'R', 'Reuse')
        }

        # Control Plane scope of an earlier run: reused only when complete and built from the templates of this run.
        $ReuseControlPlaneScope = $false
        if ($ControlPlaneScopeAction -ne 'Refresh') {
            $EarlierScope = Get-EntraOpsReusableControlPlaneScope -ClassificationTenantFolder $ClassificationTenant -ClassificationParameterScope @($ClassificationParameterScope | Where-Object { $_ -in $RbacSystems })
            if (-not $EarlierScope.Reusable) {
                if ($ControlPlaneScopeAction -eq 'Reuse') { Write-Warning "No complete Control Plane scope of an earlier run for '$TenantName' (missing: $($EarlierScope.MissingFiles -join ', ')). The scope is refreshed." }
            } elseif (-not $ReuseExistingTemplates) {
                Write-Warning 'The classification templates are downloaded again, so the Control Plane scope is refreshed with them instead of reused.'
            } elseif ($ControlPlaneScopeAction -eq 'Reuse') {
                $ReuseControlPlaneScope = $true
            } else {
                Write-Host "       Found the Control Plane scope of an earlier run for '$TenantName', updated $($EarlierScope.UpdatedAt.ToString('u')) ($($EarlierScope.AgeInHours) hour(s) ago)." -ForegroundColor Yellow
                Write-Host '       Reuse skips its update (faster, comparable with that run, without changes of the tenant since then). Refresh updates it from the tenant.' -ForegroundColor Yellow
                do {
                    try {
                        $Answer = Read-Host 'Reuse the Control Plane scope or refresh it? [U] Reuse / [F] Refresh (default)'
                    } catch {
                        throw "Unable to prompt for the Control Plane scope. Pass -ControlPlaneScopeAction Reuse or Refresh for unattended runs. $($_.Exception.Message)"
                    }
                    $Answer = ([string]$Answer).Trim()
                    $ValidAnswer = $Answer -in @('', 'U', 'Reuse', 'F', 'Refresh')
                    if (-not $ValidAnswer) { Write-Host '       Enter U to reuse or F to refresh.' -ForegroundColor Yellow }
                } until ($ValidAnswer)
                $ReuseControlPlaneScope = $Answer -in @('U', 'Reuse')
            }
        }

        # Ensure required directories exist; track newly created ones for cleanup
        New-EntraOpsDirectory -Path $ClassificationRoot      -Track $CreatedPaths
        New-EntraOpsDirectory -Path $ClassificationTemplates -Track $CreatedPaths
        New-EntraOpsDirectory -Path $ClassificationTenant    -Track $CreatedPaths
        New-EntraOpsDirectory -Path $ResolvedExportFolder    -Track $CreatedPaths

        Write-Host "       Base folder       : $EntraOpsBaseFolder" -ForegroundColor Gray
        Write-Host "       Classification    : $ClassificationRoot" -ForegroundColor Gray
        Write-Host "       EAM output        : $ResolvedExportFolder" -ForegroundColor Gray
        Write-Host "       Paths created     : $($CreatedPaths.Count)" -ForegroundColor Gray
        Write-Host "       Status            : OK" -ForegroundColor Green

        # ── Phase 4: Download latest classification files ─────────────────────────
        $TemplateStatus = if ($ReuseExistingTemplates) { 'Reusing existing classification templates and downloading missing files' } else { 'Downloading latest classification templates' }
        Set-EntraOpsAssessmentStep -Key RbacPrepare -Name $(if ($ReuseExistingTemplates) { 'Prepare the classification templates' } else { 'Download the latest classification templates' })
        & $WritePhase 4 "$TemplateStatus from AzurePrivilegedIAM..." 22

        # Snapshot pre-existing templates so teardown can delete only what THIS run downloaded. The previous
        # "Classification_*.json" wildcard removed templates the user had downloaded or authored earlier.
        $PreExistingTemplates = @()
        if (Test-Path -LiteralPath $ClassificationTemplates -ErrorAction SilentlyContinue) {
            $PreExistingTemplates = @(Get-ChildItem -LiteralPath $ClassificationTemplates -Filter "Classification_*.json" -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name)
        }

        $Classifications = if ($RunConfig.AutomatedClassificationUpdate.Classifications) {
            $RunConfig.AutomatedClassificationUpdate.Classifications
        } else { $DefaultEntraOpsConfig.AutomatedClassificationUpdate.Classifications }
        Update-EntraOpsClassificationFiles `
            -FolderClassification $ClassificationTemplates `
            -Classifications $Classifications `
            -SkipExisting:$ReuseExistingTemplates

        # Record only the templates that did not exist before this run, so teardown removes exactly those.
        if (Test-Path -LiteralPath $ClassificationTemplates -ErrorAction SilentlyContinue) {
            Get-ChildItem -LiteralPath $ClassificationTemplates -Filter "Classification_*.json" -ErrorAction SilentlyContinue |
            Where-Object { $PreExistingTemplates -notcontains $_.Name } |
            ForEach-Object { $DownloadedTemplates.Add($_.Name) | Out-Null }
        }

        Write-Host "       Status : Classification templates updated." -ForegroundColor Green

        # ── Phase 5: Update Control Plane scope ───────────────────────────────────
        # Always refresh tenant classifications and scope reasoning for selected systems, even when
        # local templates are reused. This also reapplies current tenant role action overwrites.
        $EffectiveClassificationScope = @($ClassificationParameterScope | Where-Object { $_ -in $RbacSystems })
        # A first run without an earlier export refines the scope with the export of this run (Phase 6).
        $BootstrapScope = -not $HadExistingEamData -and -not $ReuseControlPlaneScope -and $EffectiveClassificationScope.Count -gt 0
        Set-EntraOpsAssessmentStep -Key RbacPrepare -State Done
        Set-EntraOpsAssessmentStep -Key ControlPlaneRescope -Hidden:(-not $BootstrapScope)
        Set-EntraOpsAssessmentStep -Key RbacReanalyze -Hidden:(-not $BootstrapScope)
        Set-EntraOpsAssessmentStep -Key ControlPlaneScope -State Running -Name $(if ($ReuseControlPlaneScope) {
                "Reuse the Control Plane scope of $($EarlierScope.UpdatedAt.ToString('u'))"
            } else { 'Collect the initial Control Plane scope' }) -Detail $(if ($EffectiveClassificationScope.Count -gt 0) { "scope: $($EffectiveClassificationScope -join ', ')" })
        & $WritePhase 5 'Updating Control Plane scope classification...' 38
        $ScopeUpdateParameters = @{}
        if ($HasConfiguration) {
            foreach ($Name in @('AzureHighPrivilegedRoles', 'AzureHighPrivilegedScopes', 'ExposureCriticalityLevel', 'PrivilegedObjectIds', 'DeviceMgmtPrivilegedTierScope', 'EntraOpsScopes')) {
                $Value = $RunConfig.AutomatedControlPlaneScopeUpdate.$Name
                if ($null -ne $Value) { $ScopeUpdateParameters[$Name] = $Value }
            }
        }
        if (-not $ScopeUpdateParameters.ContainsKey('EntraOpsScopes')) { $ScopeUpdateParameters.EntraOpsScopes = $RbacSystems }
        $ScopeUpdateParameters.PrivilegedObjectClassificationSource = $PrivilegedObjectClassificationSource
        $ScopeUpdateParameters.ClassificationParameterScope = $EffectiveClassificationScope

        if ($ReuseControlPlaneScope) {
            Write-Host "       Reusing the Control Plane scope of $($EarlierScope.UpdatedAt.ToString('u')) ($($EarlierScope.AgeInHours) hour(s) old) and the tenant classification files in $ClassificationTenant." -ForegroundColor Gray
        } elseif ($EffectiveClassificationScope.Count -eq 0) {
            Write-Host "       No classification files require generation for the selected scope." -ForegroundColor Gray
        } else {
            Write-Host "       Effective scope : $($EffectiveClassificationScope -join ', ')" -ForegroundColor Gray
            # Without a previous export the missing EAM files are expected: the bootstrap pass below uses this run's export.
            $FirstPassParameters = @{}
            if ($ForeignEamSystems.Count -gt 0) {
                # An empty export folder, so the export of another tenant can't add its objects to this scope.
                $FirstPassEamFolder = Join-Path ([System.IO.Path]::GetTempPath()) "EntraOpsEam-$([guid]::NewGuid().ToString('N'))"
                New-Item -ItemType Directory -Path $FirstPassEamFolder -Force | Out-Null
                $FirstPassParameters.EntraOpsEamFolder = $FirstPassEamFolder
            }
            try {
                Update-EntraOpsClassificationControlPlaneScope @ScopeUpdateParameters @FirstPassParameters -SkipMissingEamDataWarning:(-not $HadExistingEamData)
            } finally {
                if ($FirstPassParameters.EntraOpsEamFolder) { Remove-Item -LiteralPath $FirstPassParameters.EntraOpsEamFolder -Recurse -Force -ErrorAction SilentlyContinue }
            }
        }

        Write-Host "       Status : Control Plane scope $(if ($ReuseControlPlaneScope) { 'reused' } else { 'updated' })." -ForegroundColor Green
        Set-EntraOpsAssessmentStep -Key ControlPlaneScope -State Done -Detail $(if ($EffectiveClassificationScope.Count -eq 0) { 'no classification files to generate for the selected scope' } elseif ($ReuseControlPlaneScope) { "$($EarlierScope.AgeInHours) hour(s) old" } else { "scope: $($EffectiveClassificationScope -join ', ')" })

        # ── Phase 6: Save EAM JSON ────────────────────────────────────────────────
        Set-EntraOpsAssessmentStep -Key RbacAnalyze -State Running -Name "Analyze the RBAC systems ($($RbacSystems -join ', '))"
        & $WritePhase 6 'Running EntraOps classification and saving Privileged EAM JSON...' 62
        Write-Host "       RbacSystems : $($RbacSystems -join ', ')" -ForegroundColor Gray
        Write-Host "       Output      : $ResolvedExportFolder" -ForegroundColor Gray

        Save-EntraOpsPrivilegedEAMJson -ExportFolder $ResolvedExportFolder -RbacSystems $RbacSystems

        Write-Host "       Status : EAM JSON saved." -ForegroundColor Green
        Set-EntraOpsAssessmentStep -Key RbacAnalyze -State Done

        if ($BootstrapScope) {
            Write-Host ""
            Set-EntraOpsAssessmentStep -Key ControlPlaneRescope -State Running -Detail 'first run: from the export of this run'
            Write-Host "       First-run bootstrap: refreshing Control Plane scope from the fresh EAM export..." -ForegroundColor Yellow
            # The API summary of the re-export counts this pass only
            Reset-EntraOpsRetryStatistic
            # Same source as the first pass: narrowing to 'EntraOps' here would drop live-source-only
            # objects (e.g. XSPM-critical assets without classified roles) from the Control Plane scope.
            Update-EntraOpsClassificationControlPlaneScope @ScopeUpdateParameters
            Set-EntraOpsAssessmentStep -Key ControlPlaneRescope -State Done
            Set-EntraOpsAssessmentStep -Key RbacReanalyze -State Running -Detail 'with the cached data of the first pass'
            # The Graph cache was populated moments ago by the first pass - only the classification
            # files changed, so the re-export can reuse it instead of re-collecting everything.
            Save-EntraOpsPrivilegedEAMJson -ExportFolder $ResolvedExportFolder -RbacSystems $RbacSystems -UseCache $true
            Set-EntraOpsAssessmentStep -Key RbacReanalyze -State Done
            Write-Host "       Status : Scope reasoning and EAM JSON refreshed from first-run output." -ForegroundColor Green
        }

        # ── Summary ───────────────────────────────────────────────────────────────
        $OutputFiles = Get-ChildItem -Path $ResolvedExportFolder -Filter "*.json" -Recurse -ErrorAction SilentlyContinue
        $OutputCount = if ($OutputFiles) { @($OutputFiles).Count } else { 0 }

        if ($Tracked) {
            Write-Host "  Privileged EAM : $OutputCount JSON file(s) in $ResolvedExportFolder" -ForegroundColor Gray
        } else {
            Write-Progress -Activity $Activity -Status "Complete." -PercentComplete 100

            Write-Host ""
            Write-Host "═══════════════════════════════════════════════════════════════════════════════" -ForegroundColor Green
            Write-Host "  Invoke-EntraOpsPrivilegedEAM  —  Complete" -ForegroundColor Green
            Write-Host "  Tenant     : $TenantName  ($TenantId)" -ForegroundColor White
            Write-Host "  Output     : $ResolvedExportFolder" -ForegroundColor White
            Write-Host "  JSON files : $OutputCount" -ForegroundColor White
            Write-Host "═══════════════════════════════════════════════════════════════════════════════" -ForegroundColor Green
            Write-Host ""

            Start-Sleep -Milliseconds 400
            Write-Progress -Activity $Activity -Completed
        }
    } catch {
        if (-not $Tracked) { Write-Progress -Activity $Activity -Completed }
        Write-Host ""
        Write-Host "  [ERROR] Invoke-EntraOpsPrivilegedEAM failed at:" -ForegroundColor Red
        Write-Host "  $($_.InvocationInfo.PositionMessage)" -ForegroundColor DarkRed
        Write-Host "  $($_.Exception.Message)" -ForegroundColor Red
        Write-Host ""
        throw
    } finally {
        # ── Always: remove classification artefacts and disconnect ────────────────
        # Null-guards protect against early failures before path variables were set.
        # The header says what happens: -KeepClassificationFiles and -KeepConnection skip these steps.
        # Invoke-EntraOpsAssessment keeps both (its own cleanup and disconnect follow): nothing happens here, and the
        # parameters it passes are not the user's, so the teardown lines are left out.
        $QuietTeardown = $Tracked -and $KeepClassificationFiles -and $KeepConnection
        $TeardownText = switch ("$([bool]$KeepClassificationFiles)/$([bool]$KeepConnection)") {
            'False/False' { 'Removing classification artefacts and disconnecting...' }
            'False/True' { 'Removing classification artefacts...' }
            'True/False' { 'Disconnecting...' }
            default { 'Keeping the classification files and the connection.' }
        }
        if (-not $QuietTeardown) { Write-Host "  [Teardown] $TeardownText" -ForegroundColor Cyan }

        if ($KeepClassificationFiles -and -not $QuietTeardown) {
            Write-Host "       Kept    : classification files in $ClassificationRoot (-KeepClassificationFiles)" -ForegroundColor DarkGray
        }

        # Remove the generated tenant-specific classification folder, but preserve the overwrite files
        # (Classification_RoleActionOverwrites.json, Classification_RoleDefinitionOverwrites.json,
        # Classification_ApiPermissionOverwrites.json and their _<Tag> variants):
        # these are tenant customization files that are commonly authored/maintained outside of this
        # cmdlet (e.g. via the ClassificationExplorer "Customize Overwrites" view, or manually) and
        # must survive a zero-config run, unlike the classification files generated by this run.
        # Only clean up a tenant folder THIS run created. Without the $CreatedPaths gate (already used for the
        # Templates and Classification root below) a zero-config run against an existing configured repo
        # permanently deleted the user's generated Classification_Azure.json / ScopeReasoning_*.json - on the
        # success path as well as on failure.
        if (-not $KeepClassificationFiles -and -not [string]::IsNullOrEmpty($ClassificationTenant) -and ($CreatedPaths -contains $ClassificationTenant) -and (Test-Path -LiteralPath $ClassificationTenant -ErrorAction SilentlyContinue)) {
            $PreservedTenantFiles = @(Get-ChildItem -LiteralPath $ClassificationTenant -File -Force -ErrorAction SilentlyContinue |
                Where-Object { Test-EntraOpsClassificationOverwriteFileName -Name $_.Name } | Select-Object -ExpandProperty Name)
            Get-ChildItem -LiteralPath $ClassificationTenant -Force -ErrorAction SilentlyContinue |
            Where-Object { $PreservedTenantFiles -notcontains $_.Name } |
            Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
            $PreservedTenantFileList = if ($PreservedTenantFiles.Count -gt 0) { $PreservedTenantFiles -join ', ' } else { 'no overwrite files' }
            Write-Host "       Cleaned : $ClassificationTenant (preserved $PreservedTenantFileList)" -ForegroundColor DarkGray

            # Remove the tenant folder itself only if it ends up empty (i.e. no preserved overwrite files remain).
            if (-not (Get-ChildItem -LiteralPath $ClassificationTenant -Force -ErrorAction SilentlyContinue)) {
                Remove-Item -LiteralPath $ClassificationTenant -Recurse -Force -ErrorAction SilentlyContinue
                Write-Host "       Removed : empty folder $ClassificationTenant" -ForegroundColor DarkGray
            }
        }

        # Templates folder: remove whole folder if we created it, otherwise only downloaded files
        if (-not $KeepClassificationFiles -and -not [string]::IsNullOrEmpty($ClassificationTemplates)) {
            if (($CreatedPaths -contains $ClassificationTemplates) -and (Test-Path -LiteralPath $ClassificationTemplates -ErrorAction SilentlyContinue)) {
                Remove-Item -LiteralPath $ClassificationTemplates -Recurse -Force -ErrorAction SilentlyContinue
                Write-Host "       Removed : $ClassificationTemplates" -ForegroundColor DarkGray
            } elseif (Test-Path -LiteralPath $ClassificationTemplates -ErrorAction SilentlyContinue) {
                # Pre-existing folder: remove only the templates this run downloaded, never ones that were
                # already present (they may be user-maintained or downloaded by an earlier configured run).
                # $DownloadedTemplates stays empty if the run failed before the download phase.
                $RemovedTemplateCount = 0
                foreach ($TemplateName in $DownloadedTemplates) {
                    $TemplatePath = Join-Path -Path $ClassificationTemplates -ChildPath $TemplateName
                    if (Test-Path -LiteralPath $TemplatePath -ErrorAction SilentlyContinue) {
                        Remove-Item -LiteralPath $TemplatePath -Force -ErrorAction SilentlyContinue
                        $RemovedTemplateCount++
                    }
                }
                Write-Host "       Cleaned : $RemovedTemplateCount downloaded template(s) from $ClassificationTemplates (pre-existing files preserved)" -ForegroundColor DarkGray
            }
        }

        # Remove Classification root if we created it and it is now empty
        if (-not $KeepClassificationFiles -and -not [string]::IsNullOrEmpty($ClassificationRoot) -and ($CreatedPaths -contains $ClassificationRoot) -and (Test-Path -LiteralPath $ClassificationRoot -ErrorAction SilentlyContinue)) {
            $Remaining = Get-ChildItem -LiteralPath $ClassificationRoot -Recurse -ErrorAction SilentlyContinue
            if (-not $Remaining) {
                Remove-Item -LiteralPath $ClassificationRoot -Recurse -Force -ErrorAction SilentlyContinue
                Write-Host "       Removed : empty root $ClassificationRoot" -ForegroundColor DarkGray
            }
        }

        # Clear EntraOps cache and disconnect from Azure / Microsoft Graph
        if ($KeepConnection) {
            if (-not $QuietTeardown) { Write-Host "       Status : Session kept connected (-KeepConnection)." -ForegroundColor Green }
        } else {
            try {
                Disconnect-EntraOps -ClearEntraOpsCache All -ErrorAction SilentlyContinue
                Write-Host "       Status : Cache cleared and session disconnected." -ForegroundColor Green
            } catch {
                Write-Warning "Disconnect-EntraOps encountered an error during teardown: $($_.Exception.Message)"
            }
        }
        Write-Host ""
    }
}
