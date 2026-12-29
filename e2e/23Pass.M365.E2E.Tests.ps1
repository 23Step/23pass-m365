#Requires -Version 7.0

BeforeAll {
    $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath '../powershell/23Pass.M365/23Pass.M365.psd1'
    Import-Module -Name $manifestPath -Force

    $script:runId = if (-not [string]::IsNullOrWhiteSpace($env:E2E_RUN_ID)) {
        $env:E2E_RUN_ID
    } else {
        (Get-Date).ToUniversalTime().ToString('yyyyMMddHHmmss')
    }

    $script:pass23ClientId = if (-not [string]::IsNullOrWhiteSpace($env:E2E_PASS23_CLIENT_ID)) {
        $env:E2E_PASS23_CLIENT_ID
    } else {
        "oidc_e2e_ps_$($script:runId)"
    }

    $script:discoveryUrl = if (-not [string]::IsNullOrWhiteSpace($env:E2E_DISCOVERY_URL)) {
        $env:E2E_DISCOVERY_URL
    } else {
        'https://auth.23pass.com/.well-known/openid-configuration'
    }

    $script:eamDisplayName = "23Pass E2E PS $($script:runId)"
    $script:eamAppDisplayName = "23Pass E2E PS EAM App $($script:runId)"
    $script:ssoOrgSlug = "e2e-ps-$($script:runId)".ToLowerInvariant()
    $script:ssoDisplayName = "23Pass E2E PS SSO $($script:runId)"
    $script:caDisplayName = "23Pass E2E PS CA $($script:runId)"
    $script:tilePrefix = "23Pass E2E PS $($script:runId) "
    $script:tileNames = @(
        "$($script:tilePrefix)23Verify",
        "$($script:tilePrefix)23Vault"
    )

    $pilotGroup = Invoke-MgGraphRequest -Method 'POST' -Uri 'https://graph.microsoft.com/v1.0/groups' -ContentType 'application/json' -OutputType 'PSObject' -Body (@{
        displayName     = "23Pass E2E PS Pilot $($script:runId)"
        description     = 'Ephemeral pilot group created by 23pass-m365 live E2E tests. Safe to delete.'
        mailEnabled     = $false
        mailNickname    = "p23e2epilot$($script:runId -replace '[^a-zA-Z0-9]', '')"
        securityEnabled = $true
    } | ConvertTo-Json -Compress)

    $breakGlassGroup = Invoke-MgGraphRequest -Method 'POST' -Uri 'https://graph.microsoft.com/v1.0/groups' -ContentType 'application/json' -OutputType 'PSObject' -Body (@{
        displayName     = "23Pass E2E PS Break-Glass $($script:runId)"
        description     = 'Ephemeral break-glass group created by 23pass-m365 live E2E tests. Safe to delete.'
        mailEnabled     = $false
        mailNickname    = "p23e2ebg$($script:runId -replace '[^a-zA-Z0-9]', '')"
        securityEnabled = $true
    } | ConvertTo-Json -Compress)

    $script:pilotGroupId = $pilotGroup.id
    $script:breakGlassGroupId = $breakGlassGroup.id
}

AfterAll {
    try {
        $null = Remove-23PassEntraIntegration `
            -EamDisplayName $script:eamDisplayName `
            -EamAppDisplayName $script:eamAppDisplayName `
            -SsoDisplayName $script:ssoDisplayName `
            -ConditionalAccessDisplayName $script:caDisplayName `
            -MyAppsDisplayName $script:tileNames `
            -IncludeEamAppRegistration `
            -Confirm:$false
    } catch {
        Write-Warning "Best-effort Remove-23PassEntraIntegration cleanup encountered: $($_.Exception.Message)"
    }

    foreach ($gid in @($script:pilotGroupId, $script:breakGlassGroupId)) {
        if (-not [string]::IsNullOrWhiteSpace($gid)) {
            try {
                $null = Invoke-MgGraphRequest -Method 'DELETE' -Uri "https://graph.microsoft.com/v1.0/groups/$gid"
            } catch {
                Write-Warning "Best-effort group cleanup ($gid) encountered: $($_.Exception.Message)"
            }
        }
    }
}

Describe '23Pass.M365 Live Microsoft Entra ID E2E' -Tag 'E2E' {
    It 'runs Test-23PassEntraReadiness against the live sandbox tenant' {
        $readiness = Test-23PassEntraReadiness
        Write-Host "Active Entra Premium SKUs: $($readiness.MatchedPremiumSkus -join ', ')"
        $readiness.TenantId | Should -Match '^[0-9a-fA-F-]{36}$'
        $readiness.HasEntraPremiumLicense | Should -BeTrue
        $readiness.ReadyForConditionalAccessEam | Should -BeTrue

        $md = Test-23PassEntraReadiness -OutputFormat 'Markdown'
        $md | Should -Match 'READY'
    }

    It 'provisions Entra EAM cleanly and updates idempotently on a second run' {
        $created = Enable-23PassEntraEam `
            -Pass23ClientId $script:pass23ClientId `
            -DisplayName $script:eamDisplayName `
            -EntraAppDisplayName $script:eamAppDisplayName `
            -DiscoveryUrl $script:discoveryUrl `
            -IncludeGroupId @($script:pilotGroupId) `
            -ExcludeGroupId @($script:breakGlassGroupId) `
            -Confirm:$false

        $created.Action | Should -Be 'Created'
        $created.EntraTenantId | Should -Match '^[0-9a-fA-F-]{36}$'
        $created.EntraAppId | Should -Match '^[0-9a-fA-F-]{36}$'
        $created.EamConfigurationId | Should -Not -BeNullOrEmpty
        $created.AdminConsentGranted | Should -BeTrue

        # Re-run to verify idempotent PATCH update path
        $updated = Enable-23PassEntraEam `
            -Pass23ClientId $script:pass23ClientId `
            -DisplayName $script:eamDisplayName `
            -EntraAppDisplayName $script:eamAppDisplayName `
            -DiscoveryUrl $script:discoveryUrl `
            -IncludeGroupId @($script:pilotGroupId) `
            -ExcludeGroupId @($script:breakGlassGroupId) `
            -Confirm:$false

        $updated.Action | Should -Be 'Updated'
        $updated.EamConfigurationId | Should -Be $created.EamConfigurationId
        $updated.EntraAppId | Should -Be $created.EntraAppId
    }

    It 'provisions secretless Entra SSO with zero Graph permissions, 15 App Roles, and WIF' {
        $sso = Enable-23PassEntraSso `
            -OrgSlug $script:ssoOrgSlug `
            -DisplayName $script:ssoDisplayName `
            -Protocol 'oidc' `
            -WorkloadIdentitySubject '109876543210987654321' `
            -Confirm:$false

        $sso.Action | Should -Be 'Created'
        $sso.GraphApiPermissionsCount | Should -Be 0
        $sso.WorkloadIdentityConfigured | Should -BeTrue
        $sso.AppRoles.Count | Should -Be 15

        # Independently read back the created App Registration from live Microsoft Graph (with replication retry)
        $liveApp = $null
        for ($attempt = 1; $attempt -le 5; $attempt++) {
            try {
                $liveApp = Invoke-MgGraphRequest -Method 'GET' -Uri "https://graph.microsoft.com/v1.0/applications/$($sso.ApplicationObjectId)?`$select=id,appId,requiredResourceAccess,appRoles" -OutputType 'PSObject'
                break
            } catch {
                if ($attempt -eq 5) { throw }
                Start-Sleep -Seconds ($attempt * 2)
            }
        }
        $liveApp | Should -Not -BeNullOrEmpty
        @($liveApp.requiredResourceAccess).Count | Should -Be 0
        @($liveApp.appRoles).Count | Should -Be 15
    }

    It 'creates run-scoped 23Verify and 23Vault Entra My Apps launcher tiles' {
        $tiles = New-23PassMyAppsTile `
            -Products @('23Verify', '23Vault') `
            -OrgSlug $script:ssoOrgSlug `
            -NamePrefix $script:tilePrefix `
            -Confirm:$false

        $tiles.Count | Should -Be 2
        ($tiles | Where-Object { $_.Product -eq '23Verify' }).Action | Should -Be 'Created'
        ($tiles | Where-Object { $_.Product -eq '23Vault' }).Action | Should -Be 'Created'
    }

    It 'creates a break-glass-safe Report-Only Conditional Access policy' {
        $ca = New-23PassConditionalAccessPolicy `
            -DisplayName $script:caDisplayName `
            -State 'enabledForReportingButNotEnforced' `
            -IncludeGroupId @($script:pilotGroupId) `
            -ExcludeGroupId @($script:breakGlassGroupId) `
            -SignInFrequencyHours 12 `
            -Confirm:$false

        $ca.Action | Should -Be 'Created'
        $ca.State | Should -Be 'enabledForReportingButNotEnforced'
        $ca.BreakGlassExcluded | Should -BeTrue
        $ca.PolicyId | Should -Not -BeNullOrEmpty
    }

    It 'cleanly removes all created Entra integration resources and verifies deletion in Graph' {
        # Allow Entra $filter search index to catch up on newly-created apps/policies
        $totalRemoved = 0
        for ($pass = 1; $pass -le 3; $pass++) {
            Start-Sleep -Seconds 5
            $removed = Remove-23PassEntraIntegration `
                -EamDisplayName $script:eamDisplayName `
                -EamAppDisplayName $script:eamAppDisplayName `
                -SsoDisplayName $script:ssoDisplayName `
                -ConditionalAccessDisplayName $script:caDisplayName `
                -MyAppsDisplayName $script:tileNames `
                -IncludeEamAppRegistration `
                -Confirm:$false
            $totalRemoved += $removed.RemovedCount
            if ($totalRemoved -ge 6) { break }
        }

        # Expected: 1 EAM policy + 1 CA policy + 1 EAM app + 1 SSO app + 2 My Apps tiles = 6
        $totalRemoved | Should -Be 6

        $remainingPolicy = Invoke-MgGraphRequest -Method 'GET' -Uri 'https://graph.microsoft.com/v1.0/policies/authenticationMethodsPolicy' -OutputType 'PSObject'
        $matched = @($remainingPolicy.authenticationMethodConfigurations | Where-Object { $_.displayName -eq $script:eamDisplayName })
        $matched.Count | Should -Be 0
    }
}
