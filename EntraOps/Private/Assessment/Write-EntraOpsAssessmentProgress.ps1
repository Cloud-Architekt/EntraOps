<#
.SYNOPSIS
    Draws the progress of the running Invoke-EntraOpsAssessment as a checklist of its phases.

.DESCRIPTION
    One progress record for the assessment (current phase, elapsed time and the share of the work done) and below it
    one record per phase, in their order:

        ✓ Initializing                done in 00:38
        ► Analyzing RBAC              [███  ] 2/4 Analyze the RBAC systems (EntraID, ...)
        ◐ Collecting Tenant Snapshot  Collect the created Tenant Governance snapshot · capturing in the background
        ○ Creating Reports            Collect the data and create the reporting apps
        ○ Finishing                   Clear the cache and disconnect

    The progress area of the console keeps these records in place while the output of the steps scrolls by; the
    progress records of the called cmdlets show below them. All records are written on every call, in the same
    order, so they keep their position. Without a console that shows progress (pipelines, $ProgressPreference
    SilentlyContinue) the lines of the phases and steps and the checklist of the summary remain.
#>
function Write-EntraOpsAssessmentProgress {
    [CmdletBinding()]
    param()

    $Tracker = $script:EntraOpsAssessmentTracker
    if ($null -eq $Tracker) { return }

    $Glyph = @{ Pending = '○'; Running = '►'; Background = '◐'; Partial = '◐'; Done = '✓'; Warning = '!'; Skipped = '–'; Failed = '✗' }
    $FinishedStates = @('Done', 'Warning', 'Skipped', 'Failed')
    $NameWidth = [int](@($Tracker.Phases | ForEach-Object { $_.Name.Length }) | Measure-Object -Maximum).Maximum
    $Now = Get-Date
    $TotalWeight = 0.0
    $DoneWeight = 0.0
    $Records = foreach ($Phase in $Tracker.Phases) {
        $Steps = @($Phase.Steps | Where-Object { -not $_.Hidden })
        $State = Get-EntraOpsAssessmentPhaseState -Phase $Phase
        $PhaseTotal = 0.0
        $PhaseDone = 0.0
        foreach ($Step in $Steps) {
            $PhaseTotal += $Step.Weight
            if ($Step.State -in $FinishedStates) { $PhaseDone += $Step.Weight } elseif ($Step.State -in 'Running', 'Background') { $PhaseDone += $Step.Weight / 2 }
        }
        $TotalWeight += $PhaseTotal
        $DoneWeight += $PhaseDone
        $Running = $Steps | Where-Object State -EQ 'Running' | Select-Object -First 1
        $Background = $Steps | Where-Object State -EQ 'Background' | Select-Object -First 1
        $Next = $Steps | Where-Object State -EQ 'Pending' | Select-Object -First 1
        $Status = switch ($State) {
            { $_ -in 'Done', 'Warning' } {
                $PhaseDuration = Get-EntraOpsAssessmentPhaseDuration -Phase $Phase
                "done$(if ($null -ne $PhaseDuration) { " in $(Format-EntraOpsAssessmentDuration -Span $PhaseDuration)" })$(if ($_ -eq 'Warning') { ' with warnings' })"
            }
            'Skipped' {
                $Reason = if ($Phase.Detail) { $Phase.Detail } else { @($Steps | Where-Object Detail | ForEach-Object Detail)[0] }
                if ($Reason) { "skipped: $Reason" } else { 'not needed in this run' }
            }
            'Running' { "$([array]::IndexOf($Steps, $Running) + 1)/$($Steps.Count) $($Running.Name)$(if ($Running.Detail) { " · $($Running.Detail)" })" }
            'Background' { "$($Background.Name) · $(if ($Background.Detail) { $Background.Detail } else { 'in the background' })" }
            'Partial' { "$(@($Steps | Where-Object { $_.State -in $FinishedStates }).Count)/$($Steps.Count) done$(if ($Next) { " · next: $($Next.Name)" })" }
            'Failed' {
                $Failed = $Steps | Where-Object State -EQ 'Failed' | Select-Object -First 1
                "failed: $($Failed.Name)$(if ($Failed.Detail) { " · $($Failed.Detail)" })"
            }
            default { @($Steps | ForEach-Object Name) -join ' · ' }
        }
        [pscustomobject]@{
            Phase   = $Phase
            State   = $State
            Status  = $(if ([string]::IsNullOrWhiteSpace($Status)) { 'waiting' } else { $Status })
            # The bar shows the share of the phase that is done: empty for a phase to come or without anything to do,
            # full for a finished one. -1 (no percentage) would fill the whole bar in the Minimal view of PowerShell 7.
            Percent = $(switch ($State) {
                    { $_ -in 'Pending', 'Skipped' } { 0 }
                    { $_ -in 'Done', 'Warning' } { 100 }
                    default { if ($PhaseTotal -gt 0) { [int][math]::Min(99, [math]::Floor($PhaseDone * 100 / $PhaseTotal)) } else { 0 } }
                })
        }
    }

    $Current = @($Records | Where-Object State -EQ 'Running') + @($Records | Where-Object State -EQ 'Background') + @($Records | Where-Object State -In 'Partial', 'Pending') | Select-Object -First 1
    $Elapsed = Format-EntraOpsAssessmentDuration -Span ($Now - $Tracker.StartedAt)
    $RootStatus = if ($Current) {
        "Phase $($Tracker.Phases.IndexOf($Current.Phase) + 1)/$($Tracker.Phases.Count) $($Current.Phase.Name) · $Elapsed elapsed"
    } else { "complete · $Elapsed" }
    $Overall = if ($TotalWeight -gt 0) { [int][math]::Min(100, [math]::Floor($DoneWeight * 100 / $TotalWeight)) } else { 0 }
    Write-Progress -Id $Tracker.ProgressId -Activity $Tracker.Title -Status $RootStatus -PercentComplete $Overall
    $Index = 0
    foreach ($Record in $Records) {
        $Index++
        Write-Progress -Id ($Tracker.ProgressId + $Index) -ParentId $Tracker.ProgressId -Activity "$($Glyph[$Record.State]) $($Record.Phase.Name.PadRight($NameWidth))" -Status $Record.Status -PercentComplete $Record.Percent
    }
    # The console host redraws at most every 200 ms; a completed record forces the redraw, so a long step shows no stale state.
    Write-Progress -Id ($Tracker.ProgressId + $Tracker.Phases.Count + 1) -Activity $Tracker.Title -Completed
}
