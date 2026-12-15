#Requires -Modules Pester

BeforeAll {
    $script:TestRepositoryRoot = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
    . "$script:TestRepositoryRoot/EntraOps/Public/Core/Install-EntraOpsRequiredModule.ps1"
    . "$script:TestRepositoryRoot/EntraOps/Private/Get-EntraOpsModuleRequirement.ps1"

    # Install-PSResource may be missing on the test host; the tests mock it
    if (-not (Get-Command -Name Install-PSResource -ErrorAction SilentlyContinue)) {
        function Install-PSResource { param($Name, $Version, $Scope, [switch]$TrustRepository) }
    }

    function New-TestModuleInfo {
        param([string]$Name, [string]$Version)
        [pscustomobject]@{ Name = $Name; Version = [version]$Version }
    }
}

Describe 'Install-EntraOpsRequiredModule' {
    BeforeEach {
        Mock Install-PSResource {}
        Mock Write-Warning {}
        Mock Import-Module {}
    }

    It 'uses a loaded module without scanning the module paths' {
        Mock Get-Module { New-TestModuleInfo -Name 'Az.Accounts' -Version '5.5.4' } -ParameterFilter { -not $ListAvailable }
        Mock Get-Module { throw 'module paths must not be scanned' } -ParameterFilter { $ListAvailable }

        Install-EntraOpsRequiredModule -ModuleName 'Az.Accounts' -MinimalVersion '2.19.0' | Should -Be 'Module Az.Accounts (v5.5.4) is available.'
        Should -Invoke Install-PSResource -Times 0 -Exactly
        Should -Invoke Import-Module -Times 0 -Exactly
    }

    It 'stops when an outdated version is already loaded even though a matching version is installed' {
        Mock Get-Module { New-TestModuleInfo -Name 'Az.Accounts' -Version '2.0.0' } -ParameterFilter { -not $ListAvailable }
        Mock Get-Module { New-TestModuleInfo -Name 'Az.Accounts' -Version '5.5.4' } -ParameterFilter { $ListAvailable }

        { Install-EntraOpsRequiredModule -ModuleName 'Az.Accounts' -MinimalVersion '5.4.0' } |
        Should -Throw '*Az.Accounts v2.0.0 is already loaded*version 5.4.0 or later*new PowerShell session*'
        Should -Invoke Install-PSResource -Times 0 -Exactly
        Should -Invoke Import-Module -Times 0 -Exactly
    }

    It 'installs exactly the required version when only other versions are available' {
        Mock Get-Module { } -ParameterFilter { -not $ListAvailable }
        Mock Get-Module { New-TestModuleInfo -Name 'SentinelEnrichment' -Version '0.2.1'; New-TestModuleInfo -Name 'SentinelEnrichment' -Version '0.3.0' } -ParameterFilter { $ListAvailable }

        Install-EntraOpsRequiredModule -ModuleName 'SentinelEnrichment' -RequiredVersion '0.2.2'

        Should -Invoke Install-PSResource -Times 1 -Exactly -ParameterFilter { $Name -eq 'SentinelEnrichment' -and $Version -eq '[0.2.2]' }
    }

    It 'does not install when the required version is already available' {
        Mock Get-Module { } -ParameterFilter { -not $ListAvailable }
        Mock Get-Module { New-TestModuleInfo -Name 'SentinelEnrichment' -Version '0.2.2'; New-TestModuleInfo -Name 'SentinelEnrichment' -Version '0.3.0' } -ParameterFilter { $ListAvailable }

        Install-EntraOpsRequiredModule -ModuleName 'SentinelEnrichment' -RequiredVersion '0.2.2' | Should -Be 'Module SentinelEnrichment (v0.2.2) is available.'
        Should -Invoke Install-PSResource -Times 0 -Exactly
    }

    It 'installs the latest version when only an older one than the minimal version is available' {
        Mock Get-Module { } -ParameterFilter { -not $ListAvailable }
        Mock Get-Module { New-TestModuleInfo -Name 'Az.Resources' -Version '6.0.0' } -ParameterFilter { $ListAvailable }

        Install-EntraOpsRequiredModule -ModuleName 'Az.Resources' -MinimalVersion '6.16.2'

        Should -Invoke Install-PSResource -Times 1 -Exactly -ParameterFilter { $Name -eq 'Az.Resources' -and [string]::IsNullOrEmpty($Version) }
    }

    It 'uses the EntraOps version requirement without a version and imports exactly the pinned version' {
        Mock Get-Module { } -ParameterFilter { -not $ListAvailable }
        Mock Get-Module { New-TestModuleInfo -Name 'SentinelEnrichment' -Version '0.3.0' } -ParameterFilter { $ListAvailable }
        Mock Import-Module {}

        Install-EntraOpsRequiredModule -ModuleName 'SentinelEnrichment' -Import

        Should -Invoke Install-PSResource -Times 1 -Exactly -ParameterFilter { $Name -eq 'SentinelEnrichment' -and $Version -eq '[0.2.2]' }
        Should -Invoke Import-Module -Times 1 -Exactly -ParameterFilter { $Name -eq 'SentinelEnrichment' -and $RequiredVersion -eq '0.2.2' -and $Global }
    }
}

Describe 'Install-EntraOpsRequiredModule module selection' {
    It 'imports the validated version when an older copy is found first in PSModulePath' {
        $moduleName = 'EntraOpsVersionProbe'
        foreach ($entry in @(@{ Root = 'first'; Version = '1.0.0' }, @{ Root = 'second'; Version = '3.0.0' })) {
            $moduleBase = Join-Path $TestDrive "$($entry.Root)/$moduleName/$($entry.Version)"
            New-Item -ItemType Directory -Path $moduleBase -Force | Out-Null
            "function Get-EntraOpsVersionProbe { '$($entry.Version)' }" | Set-Content -Path (Join-Path $moduleBase "$moduleName.psm1")
            New-ModuleManifest -Path (Join-Path $moduleBase "$moduleName.psd1") -RootModule "$moduleName.psm1" -ModuleVersion $entry.Version -FunctionsToExport 'Get-EntraOpsVersionProbe'
        }
        $previousModulePath = $env:PSModulePath
        try {
            $env:PSModulePath = @((Join-Path $TestDrive 'first'), (Join-Path $TestDrive 'second'), $previousModulePath) -join [System.IO.Path]::PathSeparator
            Install-EntraOpsRequiredModule -ModuleName $moduleName -MinimalVersion '2.0.0' | Should -Be "Module $moduleName (v3.0.0) is available."

            Get-EntraOpsVersionProbe | Should -Be '3.0.0'
            @(Get-Module -Name $moduleName).Version | Should -Be @([version]'3.0.0')
        } finally {
            Get-Module -Name $moduleName | Remove-Module -Force
            $env:PSModulePath = $previousModulePath
        }
    }
}
