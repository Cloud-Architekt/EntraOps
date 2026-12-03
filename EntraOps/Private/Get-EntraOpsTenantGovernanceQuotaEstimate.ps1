<#
.SYNOPSIS
    Estimates the share of the monthly Microsoft Graph UTCM snapshot quota that the Tenant Governance snapshots use.

.DESCRIPTION
    Microsoft Graph Tenant Configuration Management (UTCM) extracts at most 20,000 resources per tenant and month,
    cumulative across all snapshots (API limits of the UTCM API overview, Microsoft Learn, updated 2026-03-27), with
    Microsoft Entra ID P1 or P2; each Microsoft Entra ID Governance license adds 35 resources a month (Tenant Governance
    licensing, Microsoft Learn, updated 2026-11-11). TenantGovernanceSnapshot.MonthlyResourceQuota sets the quota of the
    tenant. A snapshot uses as much of it as it extracts resources, so the monthly use is the resources of one snapshot
    times the snapshots of a month.

    The snapshots of a month come from the schedule (TenantGovernanceSnapshot.SnapshotScheduledCron, by default
    '0 6 * * *', one a day): the minute and hour fields give the snapshots of a day, the day-of-month and day-of-week
    fields the days of a month (a restricted day of month and day of week add up, like cron; names like MON-FRI are
    read as their numbers). The month field doesn't lower the estimate: the quota is per month, and in a month the
    schedule runs, it runs on all these days. A schedule that cannot be read counts as daily. Snapshots outside the
    schedule, for example of Invoke-EntraOpsAssessment, come on top.

    AtRisk is set from 80 % of the quota on: the quota is used up before the end of the month, or nearly, and later
    snapshots of the month fail.

.PARAMETER ExtractedResourceCount
    The resources the snapshot extracted (CapturedResourceCount of the manifest).

.PARAMETER SnapshotScheduledCron
    The schedule of the snapshots (TenantGovernanceSnapshot.SnapshotScheduledCron). Empty: the default daily schedule.

.PARAMETER MonthlyQuota
    The resources UTCM extracts per tenant and month (TenantGovernanceSnapshot.MonthlyResourceQuota). Default: 20000.
#>
function Get-EntraOpsTenantGovernanceQuotaEstimate {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)]
        [int]$ExtractedResourceCount,

        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [AllowEmptyString()]
        [string]$SnapshotScheduledCron,

        [Parameter(Mandatory = $false)]
        [int]$MonthlyQuota = 20000
    )

    # The values a cron field selects in its range: *, ?, lists (1,15), ranges (1-5) and steps (*/6, 0-12/3).
    function Get-CronFieldCount([string]$Field, [int]$Minimum, [int]$Maximum) {
        $Size = $Maximum - $Minimum + 1
        $Count = 0
        foreach ($Part in @($Field -split ',' | Where-Object { $_ })) {
            $Range, $Step = $Part -split '/', 2
            $StepValue = 1
            if ($Step -and -not [int]::TryParse($Step, [ref]$StepValue)) { return $null }
            if ($StepValue -lt 1) { return $null }
            if ($Range -in '*', '?') { $Span = $Size }
            elseif ($Range -match '^(\d+)-(\d+)$') { $Span = [int]$Matches[2] - [int]$Matches[1] + 1 }
            elseif ($Range -match '^\d+$') { $Span = $(if ($Step) { $Maximum - [int]$Range + 1 } else { 1 }) }
            else { return $null }
            if ($Span -lt 1) { return $null }
            $Count += [math]::Ceiling($Span / $StepValue)
        }
        if ($Count -lt 1) { return $null }
        [math]::Min($Count, $Size)
    }

    $Cron = if ([string]::IsNullOrWhiteSpace($SnapshotScheduledCron)) { '0 6 * * *' } else { $SnapshotScheduledCron.Trim() }
    $Fields = @($Cron -split '\s+' | Where-Object { $_ })
    # Names of months and days of the week (JAN-DEC, SUN-SAT) as their numbers, so MON-FRI counts as 1-5.
    $NameNumbers = @{
        JAN = 1; FEB = 2; MAR = 3; APR = 4; MAY = 5; JUN = 6; JUL = 7; AUG = 8; SEP = 9; OCT = 10; NOV = 11; DEC = 12
        SUN = 0; MON = 1; TUE = 2; WED = 3; THU = 4; FRI = 5; SAT = 6
    }
    $Fields = @($Fields | ForEach-Object {
            [regex]::Replace($_, '[A-Za-z]{3}', [System.Text.RegularExpressions.MatchEvaluator] {
                    param($Match)
                    $Number = $NameNumbers[$Match.Value]
                    if ($null -ne $Number) { "$Number" } else { $Match.Value }
                })
        })
    $SnapshotsPerMonth = 31
    $Schedule = 'daily'
    if ($Fields.Count -eq 5) {
        $Minutes = Get-CronFieldCount $Fields[0] 0 59
        $Hours = Get-CronFieldCount $Fields[1] 0 23
        $DaysOfMonth = Get-CronFieldCount $Fields[2] 1 31
        $Months = Get-CronFieldCount $Fields[3] 1 12
        $DaysOfWeek = Get-CronFieldCount $Fields[4] 0 6
        if ($null -notin @($Minutes, $Hours, $DaysOfMonth, $Months, $DaysOfWeek)) {
            $DayOfMonthRestricted = $Fields[2] -notin '*', '?'
            $DayOfWeekRestricted = $Fields[4] -notin '*', '?'
            $Days = if ($DayOfMonthRestricted -and $DayOfWeekRestricted) { [math]::Min(31, $DaysOfMonth + $DaysOfWeek * 31 / 7) }
            elseif ($DayOfMonthRestricted) { $DaysOfMonth }
            elseif ($DayOfWeekRestricted) { $DaysOfWeek * 31 / 7 }
            else { 31 }
            $SnapshotsPerMonth = [math]::Max(1.0, [math]::Round([double]$Minutes * $Hours * $Days, 1))
            $Schedule = if ($SnapshotsPerMonth -le 1) { 'monthly' } elseif ($SnapshotsPerMonth -le 5) { 'weekly' } elseif ($SnapshotsPerMonth -le 31) { 'daily' } else { 'several times a day' }
        }
    }

    $Monthly = [int][math]::Round($ExtractedResourceCount * $SnapshotsPerMonth)
    # Thousands separators independent of the system culture.
    $Number = { param($Value) ([double]$Value).ToString('N0', [cultureinfo]::InvariantCulture) }
    $Share = if ($MonthlyQuota -gt 0) { $Monthly / $MonthlyQuota } else { 0 }
    [pscustomobject][ordered]@{
        ExtractedResourceCount = $ExtractedResourceCount
        SnapshotScheduledCron  = $Cron
        Schedule               = $Schedule
        SnapshotsPerMonth      = $SnapshotsPerMonth
        MonthlyResourceCount   = $Monthly
        MonthlyQuota           = $MonthlyQuota
        QuotaShare             = [math]::Round($Share, 2)
        AtRisk                 = $Share -ge 0.8
        Message                = "This snapshot extracted $(& $Number $ExtractedResourceCount) resource(s); at the schedule of SnapshotScheduledCron ('$Cron', about $SnapshotsPerMonth snapshot(s) a month) that is about $(& $Number $Monthly) of the $(& $Number $MonthlyQuota) resources Microsoft Graph extracts per tenant and month ($([int][math]::Round($Share * 100)) %), before snapshots outside the schedule."
    }
}
