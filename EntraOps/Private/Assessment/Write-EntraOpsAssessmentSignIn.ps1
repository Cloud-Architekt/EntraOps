<#
.SYNOPSIS
    Says before a sign-in or consent prompt of Invoke-EntraOpsAssessment why it opens and what it requests.

.DESCRIPTION
    An assessment can open several prompts: the sign-in to Azure and to Microsoft Graph (Connect-EntraOps), and
    later a consent to more Microsoft Graph permissions for the Tenant Governance snapshot. Before each one, the
    console shows a numbered block, and the progress area shows the step as waiting for it:

      ┌ Sign-in 2 · Microsoft Graph · contoso.onmicrosoft.com
      │ Why         : reads the objects and role assignments of Entra ID, Intune, Identity Governance and Defender
      │ Permissions : 21 delegated read permissions
      │               AdministrativeUnit.Read.All, Application.Read.All, ...
      │ Consent     : once for the organization by an administrator (app 'Microsoft Graph Command Line Tools')
      └ A browser window opens. Sign in with the account of the assessment.

.PARAMETER Service
    The service of the sign-in, for example 'Azure' or 'Microsoft Graph'.

.PARAMETER Tenant
    The tenant of the sign-in.

.PARAMETER Reason
    Why the sign-in is needed.

.PARAMETER Permission
    The permissions it requests (Microsoft Graph scopes). Without them, the line says how access is granted instead
    (-AccessText).

.PARAMETER AccessText
    The access without Microsoft Graph scopes, for example the Azure role assignments of the account.

.PARAMETER Consent
    Who consents to the permissions.

.PARAMETER AuthenticationType
    UserInteractive (a browser window) or DeviceAuthentication (a device code).

.PARAMETER StepKey
    The step of the assessment that waits for the sign-in: its detail names the sign-in in the progress area.
#>
function Write-EntraOpsAssessmentSignIn {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Service,

        [Parameter(Mandatory = $false)]
        [string]$Tenant,

        [Parameter(Mandatory = $true)]
        [string]$Reason,

        [Parameter(Mandatory = $false)]
        [string[]]$Permission,

        [Parameter(Mandatory = $false)]
        [string]$AccessText,

        [Parameter(Mandatory = $false)]
        [string]$Consent,

        [Parameter(Mandatory = $false)]
        [ValidateSet('UserInteractive', 'DeviceAuthentication')]
        [string]$AuthenticationType = 'UserInteractive',

        [Parameter(Mandatory = $false)]
        [string]$StepKey
    )

    $Tracker = $script:EntraOpsAssessmentTracker
    $Number = 1
    if ($null -ne $Tracker) {
        $Tracker.SignInCount++
        $Number = $Tracker.SignInCount
    }
    $Permissions = @($Permission | Where-Object { $_ })
    Write-Host ''
    Write-Host "  ┌ Sign-in $Number · $Service$(if ($Tenant) { " · $Tenant" })" -ForegroundColor Magenta
    Write-Host "  │ Why         : $Reason" -ForegroundColor Gray
    if ($Permissions.Count -gt 0) {
        Write-Host "  │ Permissions : $($Permissions.Count) delegated permission(s)" -ForegroundColor Gray
        # The scopes in lines of at most about 100 characters.
        $Line = ''
        foreach ($Name in $Permissions) {
            if ($Line -and ($Line.Length + $Name.Length + 2) -gt 100) {
                Write-Host "  │               $Line," -ForegroundColor DarkGray
                $Line = ''
            }
            $Line = if ($Line) { "$Line, $Name" } else { $Name }
        }
        if ($Line) { Write-Host "  │               $Line" -ForegroundColor DarkGray }
    } elseif ($AccessText) {
        Write-Host "  │ Access      : $AccessText" -ForegroundColor Gray
    }
    if ($Consent) { Write-Host "  │ Consent     : $Consent" -ForegroundColor Gray }
    Write-Host "  └ $(if ($AuthenticationType -eq 'DeviceAuthentication') { 'Enter the device code shown below at https://microsoft.com/devicelogin.' } else { 'A browser window (or the account picker of the system) opens.' })" -ForegroundColor Magenta

    if ($StepKey) {
        Set-EntraOpsAssessmentStep -Key $StepKey -Detail "waiting for sign-in $($Number): $Service$(if ($Permissions.Count) { " ($($Permissions.Count) permission(s))" })"
    }
}
