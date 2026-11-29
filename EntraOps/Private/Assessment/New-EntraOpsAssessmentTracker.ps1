<#
.SYNOPSIS
    Creates the tracker of the phases and steps of Invoke-EntraOpsAssessment.

.DESCRIPTION
    The tracker holds the phases of the assessment (for example Initializing or Analyzing RBAC) and their steps,
    with the state of each step. The progress area of the console shows it while the assessment runs
    (Write-EntraOpsAssessmentProgress: one progress record per phase below the record of the assessment), and the
    summary shows it as a checklist (Write-EntraOpsAssessmentChecklist).

    The tracker is kept for the module until Complete-EntraOpsAssessmentTracker removes it: Set-EntraOpsAssessmentStep
    updates it, also from the cmdlets the assessment calls (Invoke-EntraOpsPrivilegedEAM reports its stages). Without
    a tracker, Set-EntraOpsAssessmentStep does nothing, so these cmdlets run on their own as before.

    Steps that don't apply to the run are Hidden: they are neither shown nor counted.

.PARAMETER Title
    Activity of the progress record of the assessment, for example 'EntraOps assessment · contoso.onmicrosoft.com'.

.PARAMETER Phases
    The phases in their order, each @{ Key; Name; Steps = @(@{ Key; Name; Weight; Hidden }) }. Keys are unique across
    phases and steps. Weight (default 1) is the share of the step in the progress of the assessment.

.PARAMETER ProgressId
    Id of the progress record of the assessment. The phases use the following ids.
#>
function New-EntraOpsAssessmentTracker {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Title,

        [Parameter(Mandatory = $true)]
        [System.Collections.IDictionary[]]$Phases,

        [Parameter(Mandatory = $false)]
        [int]$ProgressId = 4710
    )

    # Set-EntraOpsAssessmentStep finds a phase or a step by its key: a key used twice would update the wrong one.
    $Keys = @(foreach ($Phase in $Phases) { $Phase.Key; foreach ($Step in @($Phase.Steps)) { $Step.Key } })
    $DuplicateKeys = @($Keys | Group-Object | Where-Object Count -GT 1 | ForEach-Object Name)
    if ($DuplicateKeys.Count -gt 0) { throw "The keys of the phases and steps of the assessment must be unique: $($DuplicateKeys -join ', ')." }

    $Tracker = [pscustomobject]@{
        Title      = $Title
        ProgressId = $ProgressId
        StartedAt  = Get-Date
        # Sign-in and consent prompts of the run so far (Write-EntraOpsAssessmentSignIn numbers them).
        SignInCount = 0
        LastAnnouncedPhase = $null
        Phases     = [System.Collections.Generic.List[object]]::new()
    }
    foreach ($Phase in $Phases) {
        $PhaseObject = [pscustomobject]@{
            Key       = [string]$Phase.Key
            Name      = [string]$Phase.Name
            # Why the phase has nothing to do, for example 'skipped with -SkipTenantGovernanceSnapshot'.
            Detail    = [string]$Phase.Detail
            # The console line of the phase was written (with the first step that runs).
            Announced = $false
            Steps     = [System.Collections.Generic.List[object]]::new()
        }
        foreach ($Step in @($Phase.Steps)) {
            $PhaseObject.Steps.Add([pscustomobject]@{
                    Key       = [string]$Step.Key
                    Name      = [string]$Step.Name
                    State     = 'Pending'
                    Detail    = [string]$Step.Detail
                    Weight    = $(if ($Step.Weight) { [double]$Step.Weight } else { 1.0 })
                    Hidden    = [bool]$Step.Hidden
                    StartedAt = $null
                    EndedAt   = $null
                })
        }
        $Tracker.Phases.Add($PhaseObject)
    }
    $script:EntraOpsAssessmentTracker = $Tracker
    Write-EntraOpsAssessmentProgress
    $Tracker
}
