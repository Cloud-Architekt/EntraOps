<#
.SYNOPSIS
    The phases and shown steps of an Invoke-EntraOpsAssessment run with their state, duration and detail.

.DESCRIPTION
    Returned by Invoke-EntraOpsAssessment -PassThru (Steps) and shown by Write-EntraOpsAssessmentChecklist. A step
    that never ran is Pending (the run stopped before it); its duration is $null. The duration of a phase is the time
    its shown steps ran, overlaps counted once (Get-EntraOpsAssessmentPhaseDuration).
#>
function Get-EntraOpsAssessmentStepSummary {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)]
        [pscustomobject]$Tracker
    )

    foreach ($Phase in $Tracker.Phases) {
        $Steps = @($Phase.Steps | Where-Object { -not $_.Hidden })
        [pscustomobject]@{
            Phase    = $Phase.Name
            State    = Get-EntraOpsAssessmentPhaseState -Phase $Phase
            Duration = Get-EntraOpsAssessmentPhaseDuration -Phase $Phase
            Detail   = $(if ($Phase.Detail) { $Phase.Detail })
            Steps    = @(foreach ($Step in $Steps) {
                    [pscustomobject]@{
                        Step     = $Step.Name
                        State    = $Step.State
                        Duration = $(if ($Step.StartedAt -and $Step.EndedAt) { $Step.EndedAt - $Step.StartedAt })
                        Detail   = $(if ($Step.Detail) { $Step.Detail })
                    }
                })
        }
    }
}
