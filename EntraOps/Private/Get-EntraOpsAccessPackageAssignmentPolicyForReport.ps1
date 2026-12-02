<#
.SYNOPSIS
    Looks up an access package assignment policy for the report generators and remembers deleted policies for the
    reporting run, and the ones that the account may not read.

.DESCRIPTION
    New-EntraOpsTenantGovernanceConfigurationAnalyzerData and New-EntraOpsAccessPackageFlowData both look up the
    assignment policies of the Tenant Governance snapshot. A policy deleted in the tenant answers 404 in both, and each
    used to write its own warning per policy, so every deleted policy was reported twice per reporting run.

    The functions in this file share run-scoped sets of policy Ids that Microsoft Graph answered with 404 (deleted) or
    403 (Forbidden: the policy exists, but the account may not read it, e.g. in a catalog without a reader role):
    - Start-EntraOpsReportingRunCache starts the set. New-EntraOpsReportingData starts it with -Force at the beginning
      of every run, so a long-lived session never reuses the results of an earlier run. A generator called on its own
      starts its own set; inside a run it uses the run's set.
    - Get-EntraOpsAccessPackageAssignmentPolicyForReport returns the policy, or $null for a deleted or a Forbidden
      policy (known from the sets or answered 404 or 403 now) without a Graph request or a warning. Any other error is
      thrown to the caller.
    - Complete-EntraOpsReportingRunCache writes one warning that lists all deleted policies and one that lists all
      Forbidden policies, and ends the sets.

    The results are only kept for the run: a new run must not depend on what an earlier one found (a role can be
    granted in between).
#>
function Start-EntraOpsReportingRunCache {
    [CmdletBinding()]
    [OutputType([bool])]
    param (
        # Start a new set even when one is active (beginning of a reporting run).
        [Parameter(Mandatory = $false)]
        [switch]$Force,

        # The command that owns an active set. When it is no longer on the call stack, the set is left over from a run
        # that ended with an error and is replaced.
        [Parameter(Mandatory = $false)]
        [System.String]$Owner = 'New-EntraOpsReportingData'
    )

    $Cache = $Script:EntraOpsReportingRunCache
    if (-not $Force -and $null -ne $Cache -and $Cache.Active) {
        if (@(Get-PSCallStack | Where-Object { $_.FunctionName -eq $Cache.Owner }).Count -gt 0) {
            return $false
        }
        Write-Verbose "Replacing the reporting run cache of '$($Cache.Owner)', which is no longer running."
    }
    $Script:EntraOpsReportingRunCache = @{
        Active                      = $true
        Owner                       = if ($Force) { $Owner } else { (Get-PSCallStack)[1].FunctionName }
        NotFoundAssignmentPolicyIds = [System.Collections.Generic.SortedSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        ForbiddenAssignmentPolicyIds = [System.Collections.Generic.SortedSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    }
    return $true
}

function Get-EntraOpsAccessPackageAssignmentPolicyForReport {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [System.String]$PolicyId
    )

    $Cache = $Script:EntraOpsReportingRunCache
    $HasCache = $null -ne $Cache -and $Cache.Active
    if ($HasCache -and $Cache.NotFoundAssignmentPolicyIds.Contains($PolicyId)) {
        Write-Verbose "Access package assignment policy $PolicyId was not found earlier in this reporting run; skipped."
        return $null
    }
    if ($HasCache -and $null -ne $Cache.ForbiddenAssignmentPolicyIds -and $Cache.ForbiddenAssignmentPolicyIds.Contains($PolicyId)) {
        Write-Verbose "Access package assignment policy $PolicyId was Forbidden earlier in this reporting run; skipped."
        return $null
    }
    try {
        # Reported once per run by Complete-EntraOpsReportingRunCache (without a run cache by the caller), not by the Graph helper
        return Invoke-EntraOpsMsGraphQuery -Uri "/beta/identityGovernance/entitlementManagement/accessPackageAssignmentPolicies/$PolicyId" -OutputType PSObject -ThrowOnFailure -SuppressNotFoundWarning -SuppressForbiddenWarning
    } catch {
        # Invoke-EntraOpsMsGraphQuery -ThrowOnFailure puts the HTTP status into Exception.Data. Without a run cache the
        # caller's own warning reports the 404 or 403.
        $StatusCode = if ($null -ne $_.Exception.Data) { "$($_.Exception.Data['StatusCode'])" }
        if ($HasCache -and $StatusCode -eq '404') {
            [void]$Cache.NotFoundAssignmentPolicyIds.Add($PolicyId)
            return $null
        }
        if ($HasCache -and $StatusCode -eq '403' -and $null -ne $Cache.ForbiddenAssignmentPolicyIds) {
            [void]$Cache.ForbiddenAssignmentPolicyIds.Add($PolicyId)
            return $null
        }
        throw
    }
}

function Complete-EntraOpsReportingRunCache {
    [CmdletBinding()]
    param ()

    $Cache = $Script:EntraOpsReportingRunCache
    if ($null -eq $Cache -or -not $Cache.Active) { return }
    $Script:EntraOpsReportingRunCache = $null
    $NotFoundIds = @($Cache.NotFoundAssignmentPolicyIds)
    if ($NotFoundIds.Count -gt 0) {
        Write-Warning "Access package assignment policies of the Tenant Governance snapshot not found in Microsoft Graph (NotFound) and skipped in the report data ($($NotFoundIds.Count)): $($NotFoundIds -join ', '). They were deleted in the tenant; the next Save-EntraOpsTenantGovernanceSnapshotJson removes their snapshot files once Microsoft Graph confirms the deletion."
    }
    $ForbiddenIds = @($Cache.ForbiddenAssignmentPolicyIds)
    if ($ForbiddenIds.Count -gt 0) {
        Write-Warning "Access package assignment policies of the Tenant Governance snapshot that exist but that your account may not read (Forbidden), skipped in the report data ($($ForbiddenIds.Count)): $($ForbiddenIds -join ', '). Their requestors and approvers are not evaluated. An Identity Governance Administrator, or a reader role on their catalog, can read them."
    }
}
