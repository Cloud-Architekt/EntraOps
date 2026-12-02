function Import-EntraOpsGlobalExclusions {
    <#
    .SYNOPSIS
        Loads the global exclusion list from Global.json.
    .DESCRIPTION
        Shared helper that loads the global exclusion list used by all EAM cmdlets
        to filter out excluded principal IDs from classification results.

        A missing, empty or unreadable Global.json never stops the collection: the cmdlet warns (once per
        session and file) and continues without exclusions. Entries that are not GUIDs are skipped.
    .PARAMETER FolderClassification
        Base folder for classification files. Defaults to $DefaultFolderClassification.
    .PARAMETER Enabled
        Whether global exclusions are enabled. If $false, returns $null.
    .OUTPUTS
        [array] Array of excluded principal IDs, or $null if disabled or nothing is excluded.
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $false)]
        [string]$FolderClassification = $DefaultFolderClassification,

        [Parameter(Mandatory = $false)]
        [bool]$Enabled = $true
    )

    if (-not $Enabled) {
        return $null
    }

    # Every EAM cmdlet loads the list again: warn once per session and file; a failing warning helper must not
    # break the collection
    $WriteWarningOnce = {
        param([string]$Reason, [string]$Message)
        try {
            Write-EntraOpsWarningOnce -Key "GlobalExclusion$Reason|$GlobalJsonPath" -Message $Message
        } catch {
            Write-Warning $Message
        }
    }

    if ([string]::IsNullOrWhiteSpace($FolderClassification)) {
        $GlobalJsonPath = '<not set>'
        & $WriteWarningOnce 'FolderMissing' "The classification folder is not set, so no Global.json is loaded and no principal is excluded. Import the module with 'Import-Module EntraOps -Force' or set `$DefaultFolderClassification."
        return $null
    }

    $GlobalJsonPath = Join-Path $FolderClassification 'Global.json'
    $CreateHint = "Run 'Initialize-EntraOpsWorkspace -Content Classification' to install it, or create it with the content [ { `"ExcludedPrincipalId`": [] } ]."

    if (-not (Test-Path -LiteralPath $GlobalJsonPath -PathType Leaf)) {
        & $WriteWarningOnce 'Missing' "Global exclusion file not found at $GlobalJsonPath; no principal is excluded. $CreateHint"
        return $null
    }

    try {
        $GlobalJsonContent = Get-Content -LiteralPath $GlobalJsonPath -Raw -ErrorAction Stop
    } catch {
        & $WriteWarningOnce 'Unreadable' "Global exclusion file $GlobalJsonPath cannot be read ($($_.Exception.Message)); no principal is excluded."
        return $null
    }

    if ([string]::IsNullOrWhiteSpace($GlobalJsonContent)) {
        & $WriteWarningOnce 'Empty' "Global exclusion file $GlobalJsonPath is empty; no principal is excluded. $CreateHint"
        return $null
    }

    try {
        $GlobalJson = $GlobalJsonContent | ConvertFrom-Json -Depth 10 -ErrorAction Stop
    } catch {
        & $WriteWarningOnce 'InvalidJson' "Global exclusion file $GlobalJsonPath is not valid JSON ($($_.Exception.Message)); no principal is excluded. Expected content: [ { `"ExcludedPrincipalId`": [ `"<object id>`" ] } ]."
        return $null
    }

    # Global.json is an array of objects (or a single object) with ExcludedPrincipalId
    $Entries = @($GlobalJson | Where-Object { $null -ne $_ -and $_.PSObject.Properties.Name -contains 'ExcludedPrincipalId' })
    if ($Entries.Count -eq 0) {
        & $WriteWarningOnce 'NoProperty' "Global exclusion file $GlobalJsonPath has no ExcludedPrincipalId property; no principal is excluded. Expected content: [ { `"ExcludedPrincipalId`": [ `"<object id>`" ] } ]."
        return $null
    }

    $ExclusionList = [System.Collections.Generic.List[string]]::new()
    $InvalidIds = [System.Collections.Generic.List[string]]::new()
    foreach ($Id in @($Entries.ExcludedPrincipalId)) {
        if ([string]::IsNullOrWhiteSpace([string]$Id)) { continue }
        $Parsed = [guid]::Empty
        if ([guid]::TryParse(([string]$Id).Trim(), [ref]$Parsed)) {
            if (-not $ExclusionList.Contains($Parsed.ToString())) { $ExclusionList.Add($Parsed.ToString()) }
        } else {
            $InvalidIds.Add([string]$Id)
        }
    }
    if ($InvalidIds.Count -gt 0) {
        & $WriteWarningOnce 'InvalidId' "Global exclusion file $GlobalJsonPath has $($InvalidIds.Count) ExcludedPrincipalId value(s) that are not object IDs (GUIDs) and are ignored: $($InvalidIds -join ', ')"
    }

    Write-Verbose "Loaded $($ExclusionList.Count) global exclusions from $GlobalJsonPath"
    if ($ExclusionList.Count -eq 0) {
        return $null
    }
    return $ExclusionList.ToArray()
}
