<#
.SYNOPSIS
    Ends the progress of Invoke-EntraOpsAssessment: removes its progress records and the tracker of the module.

.PARAMETER FailureMessage
    The run stopped with this error: steps that still run are marked Failed with it. A step in the background (the
    capture of the snapshot by Microsoft Graph) keeps its state: it goes on without the run.
#>
function Complete-EntraOpsAssessmentTracker {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [string]$FailureMessage
    )

    $Tracker = $script:EntraOpsAssessmentTracker
    if ($null -eq $Tracker) { return }
    if ($PSBoundParameters.ContainsKey('FailureMessage')) {
        foreach ($Step in @($Tracker.Phases | ForEach-Object { $_.Steps } | Where-Object State -EQ 'Running')) {
            $Step.State = 'Failed'
            $Step.EndedAt = Get-Date
            $Step.Detail = $FailureMessage
        }
    }
    for ($Index = $Tracker.Phases.Count; $Index -ge 1; $Index--) {
        Write-Progress -Id ($Tracker.ProgressId + $Index) -ParentId $Tracker.ProgressId -Activity $Tracker.Phases[$Index - 1].Name -Completed
    }
    Write-Progress -Id $Tracker.ProgressId -Activity $Tracker.Title -Completed
    $script:EntraOpsAssessmentTracker = $null
}
