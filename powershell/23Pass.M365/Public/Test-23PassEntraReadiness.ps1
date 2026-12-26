function Test-23PassEntraReadiness {
    <#
    .SYNOPSIS
        Runs a read-only Microsoft Entra ID readiness audit for 23Pass EAM, SSO, and Conditional Access.

    .DESCRIPTION
        Checks Entra ID P1/P2 licensing (required for Conditional Access), Security Defaults conflict,
        existing External Authentication Method configurations, and Conditional Access break-glass
        exclusion coverage. Ideal for MSP pre-flight validation and client QBR security reports.

    .EXAMPLE
        Test-23PassEntraReadiness -OutputFormat Markdown
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject], [string])]
    param(
        [Parameter()]
        [ValidateSet('Object', 'Json', 'Markdown')]
        [string]$OutputFormat = 'Object'
    )

    $orgResp = Invoke-23PassGraphRequest -Method 'GET' -Uri 'organization?$select=id,displayName,verifiedDomains'
    $org = if ($null -ne $orgResp -and $null -ne $orgResp.value -and $orgResp.value.Count -gt 0) { $orgResp.value[0] } else { $null }
    $tenantId = if ($null -ne $org) { $org.id } else { Get-23PassGraphContextTenantId }
    $tenantName = if ($null -ne $org) { $org.displayName } else { 'Unknown Tenant' }

    # Check Entra ID P1 / P2 capable SKUs
    $premiumSkuPartNumbers = @(
        'AAD_PREMIUM',
        'AAD_PREMIUM_P2',
        'SPB',
        'SPE_E3',
        'SPE_E5',
        'ENTERPRISEPACK',
        'EMS',
        'EMSPREMIUM',
        'M365_F1',
        'SPE_F1',
        'M365EDU_A3_FACULTY',
        'M365EDU_A5_FACULTY'
    )
    $skuResp = Invoke-23PassGraphRequest -Method 'GET' -Uri 'subscribedSkus?$select=skuPartNumber,capabilityStatus,prepaidUnits'
    $matchedPremiumSkus = @()
    if ($null -ne $skuResp -and $null -ne $skuResp.value) {
        $matchedPremiumSkus = @(
            $skuResp.value | Where-Object {
                $_.capabilityStatus -eq 'Enabled' -and $premiumSkuPartNumbers -contains $_.skuPartNumber
            } | ForEach-Object { $_.skuPartNumber } | Select-Object -Unique
        )
    }
    $hasEntraPremium = $matchedPremiumSkus.Count -gt 0

    # Check Security Defaults status (must be disabled before enabling Conditional Access)
    $secDefaultsResp = Invoke-23PassGraphRequest -Method 'GET' -Uri 'policies/identitySecurityDefaultsEnforcementPolicy'
    $securityDefaultsEnabled = ($null -ne $secDefaultsResp -and [bool]$secDefaultsResp.isEnabled)

    # Check existing External Authentication Methods
    $authMethodsResp = Invoke-23PassGraphRequest -Method 'GET' -Uri 'policies/authenticationMethodsPolicy/authenticationMethodConfigurations'
    $eamConfigs = @()
    if ($null -ne $authMethodsResp -and $null -ne $authMethodsResp.value) {
        $eamConfigs = @(
            $authMethodsResp.value | Where-Object {
                $_.'@odata.type' -eq '#microsoft.graph.externalAuthenticationMethodConfiguration'
            }
        )
    }
    $pass23EamConfigs = @(
        $eamConfigs | Where-Object {
            ($_.displayName -match '23Pass') -or
            ($null -ne $_.openIdConnectSetting -and $_.openIdConnectSetting.discoveryUrl -match '23pass\.com')
        }
    )

    # Check Conditional Access policies & break-glass exclusions
    $caResp = Invoke-23PassGraphRequest -Method 'GET' -Uri 'identity/conditionalAccess/policies?$select=id,displayName,state,conditions'
    $caPolicies = if ($null -ne $caResp -and $null -ne $caResp.value) { @($caResp.value) } else { @() }
    $enabledCaWithoutExclusions = @(
        $caPolicies | Where-Object {
            $_.state -eq 'enabled' -and
            $null -ne $_.conditions -and
            $null -ne $_.conditions.users -and
            ($null -eq $_.conditions.users.excludeUsers -or $_.conditions.users.excludeUsers.Count -eq 0) -and
            ($null -eq $_.conditions.users.excludeGroups -or $_.conditions.users.excludeGroups.Count -eq 0)
        }
    )

    $blockers = @()
    $warnings = @()

    if (-not $hasEntraPremium) {
        $blockers += 'No active Microsoft Entra ID P1/P2 (or M365 Business Premium/E3/E5) license detected. Conditional Access enforcement of External MFA requires Entra ID P1 or higher.'
    }
    if ($securityDefaultsEnabled) {
        $warnings += 'Microsoft Entra Security Defaults is currently enabled. Disable Security Defaults when transitioning to Conditional Access policies.'
    }
    if ($enabledCaWithoutExclusions.Count -gt 0) {
        $warnings += "$($enabledCaWithoutExclusions.Count) enabled Conditional Access policy(ies) have zero user/group break-glass exclusions."
    }

    $ready = ($blockers.Count -eq 0)
    $report = [pscustomobject]@{
        TenantId                        = $tenantId
        TenantName                      = $tenantName
        ReadyForConditionalAccessEam    = $ready
        HasEntraPremiumLicense          = $hasEntraPremium
        MatchedPremiumSkus              = $matchedPremiumSkus
        SecurityDefaultsEnabled         = $securityDefaultsEnabled
        TotalExternalMfaMethods         = $eamConfigs.Count
        Pass23ExternalMfaConfigured     = ($pass23EamConfigs.Count -gt 0)
        Pass23ExternalMfaStates         = @($pass23EamConfigs | ForEach-Object { "$($_.displayName): $($_.state)" })
        ConditionalAccessPolicyCount    = $caPolicies.Count
        EnabledCaWithoutExclusionsCount = $enabledCaWithoutExclusions.Count
        Blockers                        = $blockers
        Warnings                        = $warnings
        CheckedAtUtc                    = (Get-Date).ToUniversalTime().ToString('o')
    }

    if ($OutputFormat -eq 'Json') {
        return ($report | ConvertTo-Json -Depth 6)
    }

    if ($OutputFormat -eq 'Markdown') {
        $statusBadge = if ($ready) { 'READY' } else { 'ACTION REQUIRED' }
        $lines = @(
            "# 23Pass Microsoft Entra ID Readiness Audit - $tenantName",
            '',
            "- **Tenant ID:** ``$tenantId``",
            "- **Status:** **$statusBadge**",
            "- **Entra ID P1/P2 License:** $(if ($hasEntraPremium) { "Yes ($($matchedPremiumSkus -join ', '))" } else { 'No (Blocker)' })",
            "- **Security Defaults Enabled:** $(if ($securityDefaultsEnabled) { 'Yes (Warning)' } else { 'No' })",
            "- **23Pass External MFA (EAM) Configured:** $(if ($pass23EamConfigs.Count -gt 0) { "Yes ($($report.Pass23ExternalMfaStates -join '; '))" } else { 'Not yet' })",
            "- **Conditional Access Policies:** $($caPolicies.Count) total ($($enabledCaWithoutExclusions.Count) enabled without break-glass exclusions)"
        )
        if ($blockers.Count -gt 0) {
            $lines += ''
            $lines += '## Blockers'
            foreach ($b in $blockers) { $lines += "- $b" }
        }
        if ($warnings.Count -gt 0) {
            $lines += ''
            $lines += '## Warnings'
            foreach ($w in $warnings) { $lines += "- $w" }
        }
        return ($lines -join "`n")
    }

    return $report
}
