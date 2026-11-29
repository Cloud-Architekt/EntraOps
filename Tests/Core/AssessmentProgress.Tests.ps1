#Requires -Modules Pester

BeforeAll {
    $script:TestRepositoryRoot = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
    Import-Module (Join-Path $script:TestRepositoryRoot 'EntraOps/EntraOps.psd1') -Force -WarningAction SilentlyContinue
}

Describe 'Progress of Invoke-EntraOpsAssessment' {
    BeforeEach {
        InModuleScope EntraOps {
            $script:ProgressRecords = [System.Collections.Generic.List[object]]::new()
            Mock Write-Progress { $script:ProgressRecords.Add([pscustomobject]@{ Id = $Id; ParentId = $ParentId; Activity = $Activity; Status = $Status; Percent = $PercentComplete; Completed = [bool]$Completed }) }
            $null = New-EntraOpsAssessmentTracker -Title 'EntraOps assessment · contoso.onmicrosoft.com' -Phases @(
                @{ Key = 'One'; Name = 'Initializing'; Steps = @(@{ Key = 'A'; Name = 'Step A' }, @{ Key = 'B'; Name = 'Step B'; Weight = 3 }) }
                @{ Key = 'Two'; Name = 'Collecting Tenant Snapshot'; Steps = @(@{ Key = 'C'; Name = 'Step C' }) }
                @{ Key = 'Three'; Name = 'Finishing'; Steps = @(@{ Key = 'D'; Name = 'Step D' }, @{ Key = 'E'; Name = 'Step E'; Hidden = $true }) }
            )
        }
    }
    AfterEach {
        InModuleScope EntraOps { $script:EntraOpsAssessmentTracker = $null }
    }

    It 'writes one record for the assessment and one per phase below it, in their order' {
        InModuleScope EntraOps {
            $script:ProgressRecords.Clear()
            Set-EntraOpsAssessmentStep -Key A -State Running 6>$null
            # A completed record forces the redraw.
            $Flush = @($script:ProgressRecords | Select-Object -Last 1)[0]
            $Flush.Id | Should -Be 4714
            $Flush.Completed | Should -BeTrue
            $Last = @($script:ProgressRecords | Select-Object -Last 5 | Select-Object -First 4)
            @($Last.Id) | Should -Be @(4710, 4711, 4712, 4713)
            @($Last | Select-Object -Skip 1 | ForEach-Object ParentId | Select-Object -Unique) | Should -Be @(4710)
            $Last[0].Activity | Should -Be 'EntraOps assessment · contoso.onmicrosoft.com'
            $Last[0].Status | Should -Match '^Phase 1/3 Initializing · \d\d:\d\d elapsed$'
            # A running step counts half of its weight; the hidden step E counts nothing.
            $Last[0].Percent | Should -Be ([math]::Floor(0.5 * 100 / 6))
            $Last[1].Activity | Should -Match '^► Initializing\s*$'
            $Last[1].Status | Should -Be '1/2 Step A'
            $Last[2].Activity | Should -Match '^○ Collecting Tenant Snapshot$'
            $Last[2].Status | Should -Be 'Step C'
            # An empty bar for a phase to come, not a full one (-1 fills the bar in the Minimal view).
            $Last[2].Percent | Should -Be 0
            $Last[1].Percent | Should -Be ([math]::Floor(0.5 * 100 / 4))
            # Hidden steps are not listed.
            $Last[3].Status | Should -Be 'Step D'
        }
    }

    It 'derives the state of a phase from its steps' {
        InModuleScope EntraOps {
            $Tracker = $script:EntraOpsAssessmentTracker
            Set-EntraOpsAssessmentStep -Key A -State Done 6>$null
            Get-EntraOpsAssessmentPhaseState -Phase $Tracker.Phases[0] | Should -Be 'Partial'
            Set-EntraOpsAssessmentStep -Key B -State Warning 6>$null
            Get-EntraOpsAssessmentPhaseState -Phase $Tracker.Phases[0] | Should -Be 'Warning'
            @($script:ProgressRecords | Where-Object Id -EQ 4711 | Select-Object -Last 1).Percent | Should -Be 100
            Set-EntraOpsAssessmentStep -Key C -State Background -Detail 'capturing in the background' 6>$null
            Get-EntraOpsAssessmentPhaseState -Phase $Tracker.Phases[1] | Should -Be 'Background'
            $Snapshot = @($script:ProgressRecords | Where-Object Id -EQ 4712 | Select-Object -Last 1)
            $Snapshot.Activity | Should -Match '^◐ '
            $Snapshot.Status | Should -Be 'Step C · capturing in the background'
            Set-EntraOpsAssessmentStep -Key D -Hidden 6>$null
            Get-EntraOpsAssessmentPhaseState -Phase $Tracker.Phases[2] | Should -Be 'Skipped'
            Set-EntraOpsAssessmentStep -Key Three -Detail 'not needed' 6>$null
            @($script:ProgressRecords | Where-Object Id -EQ 4713 | Select-Object -Last 1).Status | Should -Be 'skipped: not needed'
            Set-EntraOpsAssessmentStep -Key C -State Failed -Detail 'boom' 6>$null
            Get-EntraOpsAssessmentPhaseState -Phase $Tracker.Phases[1] | Should -Be 'Failed'
        }
    }

    It 'writes the line of a phase with its first running step, and the line of every running step' {
        InModuleScope EntraOps {
            $Lines = @(& {
                    Set-EntraOpsAssessmentStep -Key A -State Running
                    Set-EntraOpsAssessmentStep -Key A -State Done
                    Set-EntraOpsAssessmentStep -Key B -State Running -Name 'Step B renamed'
                    Set-EntraOpsAssessmentStep -Key B -State Running
                    Set-EntraOpsAssessmentStep -Key C -State Running -Quiet
                } 6>&1 | ForEach-Object { "$_" })
            $Lines | Should -Be @('', '[1/3] Initializing', '  ► Step A', '  ► Step B renamed')
        }
    }

    It 'writes the line of a phase again, with (continued), when the phase runs again after another one' {
        InModuleScope EntraOps {
            $Lines = @(& {
                    Set-EntraOpsAssessmentStep -Key A -State Running
                    Set-EntraOpsAssessmentStep -Key A -State Done
                    Set-EntraOpsAssessmentStep -Key C -State Running
                    Set-EntraOpsAssessmentStep -Key C -State Done
                    Set-EntraOpsAssessmentStep -Key B -State Running
                } 6>&1 | ForEach-Object { "$_" })
            $Lines | Should -Be @('', '[1/3] Initializing', '  ► Step A', '', '[2/3] Collecting Tenant Snapshot', '  ► Step C', '', '[1/3] Initializing (continued)', '  ► Step B')
        }
    }

    It 'does nothing without an assessment' {
        InModuleScope EntraOps {
            $script:EntraOpsAssessmentTracker = $null
            $script:ProgressRecords.Clear()
            { Set-EntraOpsAssessmentStep -Key A -State Running 6>$null } | Should -Not -Throw
            $script:ProgressRecords.Count | Should -Be 0
        }
    }

    It 'summarizes the steps with their duration and removes the progress at the end' {
        InModuleScope EntraOps {
            $Tracker = $script:EntraOpsAssessmentTracker
            Set-EntraOpsAssessmentStep -Key A -State Running 6>$null
            $Tracker.Phases[0].Steps[0].StartedAt = (Get-Date).AddSeconds(-75)
            Set-EntraOpsAssessmentStep -Key A -State Done -Detail 'apps installed' 6>$null
            Set-EntraOpsAssessmentStep -Key B -State Running 6>$null
            Set-EntraOpsAssessmentStep -Key C -State Skipped -Detail 'with -SkipTenantGovernanceSnapshot' 6>$null
            $script:ProgressRecords.Clear()

            Complete-EntraOpsAssessmentTracker -FailureMessage 'stopped'

            $script:EntraOpsAssessmentTracker | Should -BeNullOrEmpty
            @($script:ProgressRecords | Where-Object Completed | ForEach-Object Id) | Should -Be @(4713, 4712, 4711, 4710)
            $Summary = @(Get-EntraOpsAssessmentStepSummary -Tracker $Tracker)
            @($Summary.Phase) | Should -Be @('Initializing', 'Collecting Tenant Snapshot', 'Finishing')
            @($Summary.State) | Should -Be @('Failed', 'Skipped', 'Pending')
            $Summary[0].Steps[0].Duration.TotalSeconds | Should -BeGreaterOrEqual 75
            $Summary[0].Steps[1].State | Should -Be 'Failed'
            $Summary[0].Steps[1].Detail | Should -Be 'stopped'
            $Summary[1].Steps[0].Duration | Should -BeNullOrEmpty
            @($Summary[2].Steps.Step) | Should -Be @('Step D')

            $Text = (Write-EntraOpsAssessmentChecklist -Tracker $Tracker 6>&1 | ForEach-Object { "$_" }) -join "`n"
            $Text | Should -Match '✗ 01:1\d  Initializing'
            $Text | Should -Match '✓ 01:1\d  Step A · apps installed'
            $Text | Should -Match '–\s+Collecting Tenant Snapshot · skipped'
            $Text | Should -Match '–\s+Step C · skipped: with -SkipTenantGovernanceSnapshot'
            $Text | Should -Match '○\s+Step D · not run'
        }
    }

    It 'counts a background step from the wait for it and a phase as the sum of its steps' {
        InModuleScope EntraOps {
            $Tracker = $script:EntraOpsAssessmentTracker
            $Steps = $Tracker.Phases[0].Steps
            # Step C is captured in the background: no duration until the run waits for it.
            Set-EntraOpsAssessmentStep -Key C -State Background -Detail 'capturing in the background' 6>$null
            $Tracker.Phases[1].Steps[0].StartedAt | Should -BeNullOrEmpty
            Set-EntraOpsAssessmentStep -Key C -State Running 6>$null
            $Tracker.Phases[1].Steps[0].StartedAt = (Get-Date).AddSeconds(-30)
            Set-EntraOpsAssessmentStep -Key C -State Done 6>$null

            # Steps A and B run apart (20 and 40 seconds, ten minutes between them): the phase took 01:00, not 10:40.
            $Now = Get-Date
            $Steps[0].StartedAt = $Now.AddSeconds(-640); $Steps[0].EndedAt = $Now.AddSeconds(-620); $Steps[0].State = 'Done'
            $Steps[1].StartedAt = $Now.AddSeconds(-40); $Steps[1].EndedAt = $Now; $Steps[1].State = 'Done'

            $Summary = @(Get-EntraOpsAssessmentStepSummary -Tracker $Tracker)
            $Summary[0].Duration.TotalSeconds | Should -Be 60
            [int]$Summary[1].Duration.TotalSeconds | Should -BeIn 30, 31
            $Summary[2].Duration | Should -BeNullOrEmpty

            $script:ProgressRecords.Clear()
            Write-EntraOpsAssessmentProgress
            @($script:ProgressRecords | Where-Object Id -EQ 4711 | Select-Object -Last 1).Status | Should -Be 'done in 01:00'
        }
    }

    It 'counts the time of steps that run within another once' {
        InModuleScope EntraOps {
            $Tracker = $script:EntraOpsAssessmentTracker
            $Steps = $Tracker.Phases[0].Steps
            # Step B (a consent prompt) runs within step A (the request of the snapshot): 01:00, not 01:30.
            $Now = Get-Date
            $Steps[0].StartedAt = $Now.AddSeconds(-60); $Steps[0].EndedAt = $Now; $Steps[0].State = 'Done'
            $Steps[1].StartedAt = $Now.AddSeconds(-45); $Steps[1].EndedAt = $Now.AddSeconds(-15); $Steps[1].State = 'Done'
            (Get-EntraOpsAssessmentStepSummary -Tracker $Tracker)[0].Duration.TotalSeconds | Should -Be 60

            # A step that starts within one and ends after it extends the span.
            $Steps[1].StartedAt = $Now.AddSeconds(-30); $Steps[1].EndedAt = $Now.AddSeconds(20)
            (Get-EntraOpsAssessmentStepSummary -Tracker $Tracker)[0].Duration.TotalSeconds | Should -Be 80
        }
    }

    It 'counts a background step that ends without a wait as taking no time' {
        InModuleScope EntraOps {
            $Tracker = $script:EntraOpsAssessmentTracker
            Set-EntraOpsAssessmentStep -Key C -State Background 6>$null
            $Tracker.Phases[1].Steps[0].StartedAt | Should -BeNullOrEmpty
            Set-EntraOpsAssessmentStep -Key C -State Warning -Detail '480 resource(s) captured in 07:38' 6>$null
            (Get-EntraOpsAssessmentStepSummary -Tracker $Tracker)[1].Duration.TotalSeconds | Should -BeLessThan 1
        }
    }

    It 'formats durations from one hour on with hours' {
        InModuleScope EntraOps {
            Format-EntraOpsAssessmentDuration -Span ([timespan]::FromSeconds(75)) | Should -Be '01:15'
            Format-EntraOpsAssessmentDuration -Span ([timespan]::FromMinutes(61)) | Should -Be '1:01:00'
        }
    }
}
