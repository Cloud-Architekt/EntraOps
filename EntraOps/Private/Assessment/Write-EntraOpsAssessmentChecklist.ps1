<#
.SYNOPSIS
    Writes the phases and steps of an Invoke-EntraOpsAssessment run as a checklist, for its summary.

.DESCRIPTION
      ✓ 00:41  Initializing
          ✓ 00:01  Initialize the workspace · reporting apps installed (version 1.2.0)
          –        Request the Tenant Governance snapshot · skipped: with -SkipTenantGovernanceSnapshot
      ✓ 08:12  Analyzing RBAC
          ...

    A step that never ran (the run stopped before it) is shown as ○.
#>
function Write-EntraOpsAssessmentChecklist {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [pscustomobject]$Tracker
    )

    $Glyph = @{ Pending = '○'; Running = '►'; Background = '◐'; Partial = '◐'; Done = '✓'; Warning = '!'; Skipped = '–'; Failed = '✗' }
    $Color = @{ Pending = 'DarkGray'; Running = 'Yellow'; Background = 'Yellow'; Partial = 'Yellow'; Done = 'Green'; Warning = 'Yellow'; Skipped = 'DarkGray'; Failed = 'Red' }
    $Summary = @(Get-EntraOpsAssessmentStepSummary -Tracker $Tracker)
    # The duration first, so the names (with the RBAC systems, for example) need no column of their own.
    $Time = { param($Span) if ($null -ne $Span) { Format-EntraOpsAssessmentDuration -Span $Span } else { '' } }
    $TimeWidth = [math]::Max(5, [int](@($Summary | ForEach-Object { & $Time $_.Duration; foreach ($Step in $_.Steps) { & $Time $Step.Duration } }) | ForEach-Object Length | Measure-Object -Maximum).Maximum)

    foreach ($Phase in $Summary) {
        $PhaseText = "$($Phase.Phase)$(if ($Phase.State -eq 'Skipped') { " · skipped$(if ($Phase.Detail) { ": $($Phase.Detail)" })" })"
        Write-Host ("  {0} {1}  {2}" -f $Glyph[$Phase.State], (& $Time $Phase.Duration).PadLeft($TimeWidth), $PhaseText) -ForegroundColor $Color[$Phase.State]
        foreach ($Step in $Phase.Steps) {
            $Detail = switch ($Step.State) {
                'Skipped' { "skipped$(if ($Step.Detail) { ": $($Step.Detail)" })" }
                'Pending' { 'not run' }
                default { $Step.Detail }
            }
            Write-Host ("      {0} {1}  {2}{3}" -f $Glyph[$Step.State], (& $Time $Step.Duration).PadLeft($TimeWidth), $Step.Step, $(if ($Detail) { " · $Detail" })) -ForegroundColor $(if ($Step.State -eq 'Done') { 'Gray' } else { $Color[$Step.State] })
        }
    }
}
