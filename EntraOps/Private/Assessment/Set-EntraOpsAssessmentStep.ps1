<#
.SYNOPSIS
    Updates a step (or the detail of a phase) of the running Invoke-EntraOpsAssessment and redraws its progress.

.DESCRIPTION
    Does nothing without an assessment (New-EntraOpsAssessmentTracker), so cmdlets that the assessment calls, like
    Invoke-EntraOpsPrivilegedEAM, can report their stages and still run on their own unchanged.

    A step that starts running writes its line to the console ("  ► <step>"), the first one of a phase also the line
    of the phase ("[2/5] Analyzing RBAC"), so the output of the step follows its name. A phase that continues after
    another one ran (the reports after the wait for the snapshot) writes its line again, with "(continued)". The
    progress area shows the state of all phases.

    States: Pending, Running, Background (runs while other steps do, like the capture of the Tenant Governance
    snapshot), Done, Warning (done with a limitation), Skipped and Failed.

.PARAMETER Key
    Key of the step, or of a phase to set its Detail.

.PARAMETER State
    New state of the step.

.PARAMETER Name
    New name of the step, for example with the RBAC systems it analyzes.

.PARAMETER Detail
    Detail of the step: a live status while it runs (shown in the progress area), the result or the reason of a
    skipped step afterwards (shown in the checklist of the summary). For a phase: why it has nothing to do.

.PARAMETER Hidden
    Hides the step (-Hidden) when it doesn't apply to the run, or shows it again (-Hidden:$false).

.PARAMETER Quiet
    Doesn't write the console line of a step that starts running.
#>
function Set-EntraOpsAssessmentStep {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Changes the in-memory progress of the assessment only.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Key,

        [Parameter(Mandatory = $false)]
        [ValidateSet('Pending', 'Running', 'Background', 'Done', 'Warning', 'Skipped', 'Failed')]
        [string]$State,

        [Parameter(Mandatory = $false)]
        [string]$Name,

        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [AllowEmptyString()]
        [string]$Detail,

        [Parameter(Mandatory = $false)]
        [switch]$Hidden,

        [Parameter(Mandatory = $false)]
        [switch]$Quiet
    )

    $Tracker = $script:EntraOpsAssessmentTracker
    if ($null -eq $Tracker) { return }

    $Phase = $null
    $Step = $null
    foreach ($Candidate in $Tracker.Phases) {
        if ($Candidate.Key -eq $Key) {
            if ($PSBoundParameters.ContainsKey('Detail')) { $Candidate.Detail = [string]$Detail }
            Write-EntraOpsAssessmentProgress
            return
        }
        $Step = $Candidate.Steps | Where-Object Key -EQ $Key | Select-Object -First 1
        if ($Step) { $Phase = $Candidate; break }
    }
    if (-not $Step) {
        Write-Verbose "Unknown step '$Key' of the assessment."
        return
    }

    if (-not [string]::IsNullOrWhiteSpace($Name)) { $Step.Name = $Name }
    if ($PSBoundParameters.ContainsKey('Detail')) { $Step.Detail = [string]$Detail }
    if ($PSBoundParameters.ContainsKey('Hidden')) { $Step.Hidden = [bool]$Hidden }

    if ($State -and $State -ne $Step.State) {
        $Now = Get-Date
        switch ($State) {
            'Pending' { $Step.StartedAt = $null; $Step.EndedAt = $null }
            # The duration of a step is the time the run spends on it: a step in the background (the capture of the
            # snapshot by Microsoft Graph, while the run goes on) counts from the moment the run waits for it.
            'Running' { if (-not $Step.StartedAt) { $Step.StartedAt = $Now } }
            { $_ -in 'Done', 'Warning', 'Failed' } {
                if (-not $Step.StartedAt) { $Step.StartedAt = $Now }
                $Step.EndedAt = $Now
            }
            # A skipped step took no time.
            'Skipped' { $Step.EndedAt = $Now }
        }
        $Step.State = $State
        if ($State -eq 'Running' -and -not $Quiet -and -not $Step.Hidden) {
            if ($Tracker.LastAnnouncedPhase -ne $Phase.Key) {
                $Continued = $Phase.Announced
                $Phase.Announced = $true
                $Tracker.LastAnnouncedPhase = $Phase.Key
                Write-Host ''
                Write-Host "[$($Tracker.Phases.IndexOf($Phase) + 1)/$($Tracker.Phases.Count)] $($Phase.Name)$(if ($Continued) { ' (continued)' })" -ForegroundColor Cyan
            }
            Write-Host "  ► $($Step.Name)" -ForegroundColor White
        }
    }
    Write-EntraOpsAssessmentProgress
}
