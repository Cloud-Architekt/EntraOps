<#
.SYNOPSIS
    The state of a phase of Invoke-EntraOpsAssessment, from the states of its shown steps.

.DESCRIPTION
    Skipped without a shown step or when all are skipped; Failed when a step failed; Running when a step runs;
    Background when a step runs in the background (and none in the foreground); Done or Warning when all steps are
    finished; Partial when some are finished and others are still to come; otherwise Pending.
#>
function Get-EntraOpsAssessmentPhaseState {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [pscustomobject]$Phase
    )

    $States = @($Phase.Steps | Where-Object { -not $_.Hidden } | ForEach-Object State)
    $Finished = @($States | Where-Object { $_ -in 'Done', 'Warning', 'Skipped', 'Failed' })
    if ($States.Count -eq 0 -or @($States | Where-Object { $_ -ne 'Skipped' }).Count -eq 0) { return 'Skipped' }
    if ($States -contains 'Failed') { return 'Failed' }
    if ($States -contains 'Running') { return 'Running' }
    if ($States -contains 'Background') { return 'Background' }
    if ($Finished.Count -eq $States.Count) { return $(if ($States -contains 'Warning') { 'Warning' } else { 'Done' }) }
    if ($Finished.Count -gt 0) { return 'Partial' }
    'Pending'
}
