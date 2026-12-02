<#
.SYNOPSIS
    The duration of a phase of Invoke-EntraOpsAssessment: the time its shown steps ran, overlaps counted once.

.DESCRIPTION
    Not the span from the first start to the last end: the steps of a phase can run apart (the reports that don't need
    the Tenant Governance snapshot before the wait for it, the others after it), and a step in the background counts
    only from the moment the run waits for it (Set-EntraOpsAssessmentStep). Steps can also run within another (the
    consent prompt within the request of the snapshot), so the time of overlapping steps counts once. So the phases add
    up to the duration of the run. $null when no shown step has a duration yet (a phase to come or a skipped one).
#>
function Get-EntraOpsAssessmentPhaseDuration {
    [CmdletBinding()]
    [OutputType([timespan])]
    param(
        [Parameter(Mandatory = $true)]
        [pscustomobject]$Phase
    )

    $Spans = @($Phase.Steps | Where-Object { -not $_.Hidden -and $_.StartedAt -and $_.EndedAt -and $_.EndedAt -ge $_.StartedAt } | Sort-Object StartedAt)
    if ($Spans.Count -eq 0) { return $null }
    $Total = [timespan]::Zero
    $Start = $Spans[0].StartedAt
    $End = $Spans[0].EndedAt
    foreach ($Span in @($Spans | Select-Object -Skip 1)) {
        if ($Span.StartedAt -le $End) {
            if ($Span.EndedAt -gt $End) { $End = $Span.EndedAt }
        } else {
            $Total += $End - $Start
            $Start = $Span.StartedAt
            $End = $Span.EndedAt
        }
    }
    $Total + ($End - $Start)
}
