<#
.SYNOPSIS
    A duration as mm:ss, or h:mm:ss from one hour on ({0:mm\:ss} alone restarts at 00:00 after an hour).
#>
function Format-EntraOpsAssessmentDuration {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [timespan]$Span
    )

    if ($Span -lt [timespan]::Zero) { $Span = [timespan]::Zero }
    if ($Span.TotalHours -ge 1) { '{0}:{1:mm\:ss}' -f [math]::Floor($Span.TotalHours), $Span } else { '{0:mm\:ss}' -f $Span }
}
