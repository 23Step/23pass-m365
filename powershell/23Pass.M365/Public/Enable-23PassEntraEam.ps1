function Enable-23PassEntraEam {
    <#
    .SYNOPSIS
        Provisions 23Pass as a Microsoft Entra ID External Authentication Method (EAM) for verified 3FA/4FA.

    .DESCRIPTION
        Idempotently creates (or reuses) a Microsoft Entra App Registration and Service Principal configured
        with minimal OIDC scopes (openid, profile), optionally grants tenant-wide admin consent, and creates
        or updates the Microsoft Graph v1.0 externalAuthenticationMethodConfiguration policy pointing to 23Pass.

        Outputs the EntraTenantId and EntraAppId required to pin your 23Pass OIDC 3FA Provider client for
        cryptographic id_token_hint verification and 1-to-1 user binding.

    .EXAMPLE
        Enable-23PassEntraEam -Pass23ClientId 'oidc_live_abc123' -IncludeGroupId '11111111-1111-1111-1111-111111111111' -ExcludeGroupId '22222222-2222-2222-2222-222222222222' -WhatIf
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Pass23ClientId,

        [Parameter()]
        [ValidateLength(2, 64)]
        [string]$DisplayName = '23Pass Verified 3FA',

        [Parameter()]
        [ValidateSet('enabled', 'disabled')]
        [string]$State = 'enabled',

        [Parameter()]
        [ValidatePattern('^https://.+/.well-known/openid-configuration$')]
        [string]$DiscoveryUrl = 'https://auth.23pass.com/.well-known/openid-configuration',

        [Parameter()]
        [ValidatePattern('^https://')]
        [string]$AuthorizeEndpoint = 'https://auth.23pass.com/oidc/authorize',

        [Parameter()]
        [ValidatePattern('^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')]
        [string]$ExistingEntraAppId,

        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string]$EntraAppDisplayName = '23Pass External Authentication Method',

        [Parameter()]
        [ValidateSet('AzureADMyOrg', 'AzureADMultipleOrgs')]
        [string]$SignInAudience = 'AzureADMyOrg',

        [Parameter()]
        [switch]$IncludeAllUsers,

        [Parameter()]
        [string[]]$IncludeGroupId = @(),

        [Parameter()]
        [string[]]$ExcludeGroupId = @(),

        [Parameter()]
        [switch]$SkipAdminConsent
    )

    if (-not $IncludeAllUsers -and ($null -eq $IncludeGroupId -or $IncludeGroupId.Count -eq 0)) {
        throw 'Specify -IncludeAllUsers or at least one security group Object ID via -IncludeGroupId.'
    }

    $msGraphAppId = '00000003-0000-0000-c000-000000000000'
    $openIdScopeId = '37f7f235-527c-4136-accd-4a02d197296e'
    $profileScopeId = '14dad69e-099b-42c9-810b-d002981feec1'

    $tenantId = Get-23PassGraphContextTenantId
    $entraAppId = $ExistingEntraAppId
    $appObjectId = $null

    if ([string]::IsNullOrWhiteSpace($entraAppId)) {
        $escapedAppName = ConvertTo-23PassODataString -Value $EntraAppDisplayName
        $existingApps = Invoke-23PassGraphRequest -Method 'GET' -Uri "applications?`$filter=displayName eq '$escapedAppName'&`$select=id,appId,displayName"

        if ($null -ne $existingApps -and $null -ne $existingApps.value -and $existingApps.value.Count -gt 0) {
            $appObjectId = $existingApps.value[0].id
            $entraAppId = $existingApps.value[0].appId
            Write-Verbose "Reusing existing Entra EAM App Registration '$EntraAppDisplayName' ($entraAppId)."
        } else {
            $appPayload = @{
                displayName            = $EntraAppDisplayName
                signInAudience         = $SignInAudience
                web                    = @{
                    redirectUris          = @($AuthorizeEndpoint)
                    implicitGrantSettings = @{
                        enableIdTokenIssuance     = $true
                        enableAccessTokenIssuance = $false
                    }
                }
                requiredResourceAccess = @(
                    @{
                        resourceAppId  = $msGraphAppId
                        resourceAccess = @(
                            @{ id = $openIdScopeId; type = 'Scope' },
                            @{ id = $profileScopeId; type = 'Scope' }
                        )
                    }
                )
            }

            if ($PSCmdlet.ShouldProcess("Entra App Registration '$EntraAppDisplayName'", 'Create')) {
                $createdApp = Invoke-23PassGraphRequest -Method 'POST' -Uri 'applications' -Body $appPayload
                $appObjectId = $createdApp.id
                $entraAppId = $createdApp.appId
            } else {
                $entraAppId = '00000000-0000-0000-0000-000000000000'
            }
        }
    }

    # Ensure Service Principal exists in target tenant
    $spObjectId = $null
    if ($entraAppId -ne '00000000-0000-0000-0000-000000000000') {
        $existingSp = Invoke-23PassGraphRequest -Method 'GET' -Uri "servicePrincipals?`$filter=appId eq '$entraAppId'&`$select=id,appId"
        if ($null -ne $existingSp -and $null -ne $existingSp.value -and $existingSp.value.Count -gt 0) {
            $spObjectId = $existingSp.value[0].id
        } elseif ($PSCmdlet.ShouldProcess("Service Principal for AppId '$entraAppId'", 'Create')) {
            $spPayload = @{
                appId = $entraAppId
                tags  = @('WindowsAzureActiveDirectoryIntegratedApp', 'HideApp')
            }
            $createdSp = Invoke-23PassGraphRequest -Method 'POST' -Uri 'servicePrincipals' -Body $spPayload
            $spObjectId = $createdSp.id
        }
    }

    # Optional tenant-wide admin consent for minimal openid/profile scopes
    $consentGranted = $false
    if (-not $SkipAdminConsent -and -not [string]::IsNullOrWhiteSpace($spObjectId)) {
        $graphSpResp = Invoke-23PassGraphRequest -Method 'GET' -Uri "servicePrincipals?`$filter=appId eq '$msGraphAppId'&`$select=id"
        $graphSpId = if ($null -ne $graphSpResp -and $null -ne $graphSpResp.value -and $graphSpResp.value.Count -gt 0) {
            $graphSpResp.value[0].id
        } else {
            $null
        }

        if (-not [string]::IsNullOrWhiteSpace($graphSpId)) {
            $existingGrants = Invoke-23PassGraphRequest -Method 'GET' -Uri "oauth2PermissionGrants?`$filter=clientId eq '$spObjectId' and resourceId eq '$graphSpId'"
            if ($null -ne $existingGrants -and $null -ne $existingGrants.value -and $existingGrants.value.Count -gt 0) {
                $consentGranted = $true
            } elseif ($PSCmdlet.ShouldProcess("Tenant-wide admin consent (openid, profile) for '$EntraAppDisplayName'", 'Grant')) {
                $grantPayload = @{
                    clientId    = $spObjectId
                    consentType = 'AllPrincipals'
                    resourceId  = $graphSpId
                    scope       = 'openid profile'
                }
                $null = Invoke-23PassGraphRequest -Method 'POST' -Uri 'oauth2PermissionGrants' -Body $grantPayload
                $consentGranted = $true
            }
        }
    }

    [object[]]$includeTargets = @(
        if ($IncludeAllUsers) {
            @{
                id                     = 'all_users'
                targetType             = 'group'
                isRegistrationRequired = $false
            }
        } else {
            foreach ($gid in $IncludeGroupId) {
                @{
                    id                     = $gid
                    targetType             = 'group'
                    isRegistrationRequired = $false
                }
            }
        }
    )

    [object[]]$excludeTargets = @(
        foreach ($gid in $ExcludeGroupId) {
            @{
                id         = $gid
                targetType = 'group'
            }
        }
    )

    # Check if EAM configuration already exists
    $policyConfigs = Invoke-23PassGraphRequest -Method 'GET' -Uri 'policies/authenticationMethodsPolicy/authenticationMethodConfigurations'
    $existingEam = $null
    if ($null -ne $policyConfigs -and $null -ne $policyConfigs.value) {
        $existingEam = $policyConfigs.value | Where-Object {
            $_.'@odata.type' -eq '#microsoft.graph.externalAuthenticationMethodConfiguration' -and (
                $_.displayName -eq $DisplayName -or
                ($null -ne $_.openIdConnectSetting -and $_.openIdConnectSetting.clientId -eq $Pass23ClientId)
            )
        } | Select-Object -First 1
    }

    $eamId = $null
    $action = 'WhatIf'

    if ($null -ne $existingEam) {
        $eamId = $existingEam.id
        $patchBody = @{
            '@odata.type'        = '#microsoft.graph.externalAuthenticationMethodConfiguration'
            state                = $State
            appId                = $entraAppId
            openIdConnectSetting = @{
                clientId     = $Pass23ClientId
                discoveryUrl = $DiscoveryUrl
            }
            includeTargets       = $includeTargets
            excludeTargets       = $excludeTargets
        }

        if ($PSCmdlet.ShouldProcess("Entra EAM Policy '$DisplayName' ($eamId)", 'Update')) {
            $null = Invoke-23PassGraphRequest -Method 'PATCH' -Uri "policies/authenticationMethodsPolicy/authenticationMethodConfigurations/$eamId" -Body $patchBody
            $action = 'Updated'
        }
    } else {
        $createBody = @{
            '@odata.type'        = '#microsoft.graph.externalAuthenticationMethodConfiguration'
            displayName          = $DisplayName
            state                = $State
            appId                = $entraAppId
            openIdConnectSetting = @{
                clientId     = $Pass23ClientId
                discoveryUrl = $DiscoveryUrl
            }
            includeTargets       = $includeTargets
            excludeTargets       = $excludeTargets
        }

        if ($PSCmdlet.ShouldProcess("Entra EAM Policy '$DisplayName'", 'Create')) {
            $createdEam = Invoke-23PassGraphRequest -Method 'POST' -Uri 'policies/authenticationMethodsPolicy/authenticationMethodConfigurations' -Body $createBody
            $eamId = $createdEam.id
            $action = 'Created'
        }
    }

    return [pscustomobject]@{
        Action                   = $action
        EntraTenantId            = $tenantId
        EntraAppId               = $entraAppId
        ApplicationObjectId      = $appObjectId
        ServicePrincipalObjectId = $spObjectId
        EamConfigurationId       = $eamId
        DisplayName              = $DisplayName
        State                    = $State
        Pass23ClientId           = $Pass23ClientId
        DiscoveryUrl             = $DiscoveryUrl
        ExpectedRedirectUri      = 'https://login.microsoftonline.com/common/federation/externalauthprovider'
        AdminConsentGranted      = $consentGranted
    }
}
