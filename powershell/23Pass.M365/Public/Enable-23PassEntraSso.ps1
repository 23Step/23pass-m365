function Enable-23PassEntraSso {
    <#
    .SYNOPSIS
        Provisions a secretless Microsoft Entra ID Enterprise Application for 23Pass, 23Verify, and 23Vault SSO.

    .DESCRIPTION
        Creates or updates a single-tenant Microsoft Entra App Registration and Enterprise Application with
        ZERO Microsoft Graph API permissions, all 15 RBAC App Roles (including 23Verify, 23Vault, and 23AML roles),
        and optional Workload Identity Federation (OIDC) or SAML 2.0 configuration.

    .EXAMPLE
        Enable-23PassEntraSso -OrgSlug 'acme-au' -WorkloadIdentitySubject '109876543210987654321' -WhatIf
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [ValidatePattern('^[a-z0-9][a-z0-9-]{0,62}[a-z0-9]$')]
        [string]$OrgSlug,

        [Parameter()]
        [string]$DisplayName,

        [Parameter()]
        [ValidateSet('oidc', 'saml')]
        [string]$Protocol = 'oidc',

        [Parameter()]
        [ValidatePattern('^https://[^/]+$')]
        [string]$Pass23AppOrigin = 'https://app.23pass.com.au',

        [Parameter()]
        [string]$WorkloadIdentitySubject,

        [Parameter()]
        [string]$WifIssuer = 'https://accounts.google.com',

        [Parameter()]
        [string]$WifAudience = 'api://AzureADTokenExchange',

        [Parameter()]
        [bool]$RequireAssignment = $true,

        [Parameter()]
        [ValidateSet('SecurityGroup', 'None')]
        [string]$GroupMembershipClaims = 'SecurityGroup',

        [Parameter()]
        [switch]$HideFromMyApps
    )

    $effectiveName = if ([string]::IsNullOrWhiteSpace($DisplayName)) { "23Pass ($OrgSlug)" } else { $DisplayName }
    $tenantId = Get-23PassGraphContextTenantId

    $oidcRedirectUri = "$Pass23AppOrigin/api/auth/dashboard/sso/oidc/callback"
    $oidcInitiateUri = "$Pass23AppOrigin/api/auth/dashboard/sso/oidc/start?org=$OrgSlug"
    $logoutUrl = "$Pass23AppOrigin/admin"
    $samlEntityId = "$Pass23AppOrigin/api/auth/dashboard/sso/saml/metadata/$OrgSlug"
    $samlAcsUrl = "$Pass23AppOrigin/api/auth/dashboard/sso/saml/acs/$OrgSlug"
    $samlStartUrl = "$Pass23AppOrigin/api/auth/dashboard/sso/saml/start?org=$OrgSlug"
    $scimBaseUrl = "$Pass23AppOrigin/api/scim/v2"

    $desiredRoles = @(
        @{ value = '23pass-owners'; displayName = '23Pass Owners'; description = 'Full 23Pass, 23Verify, and 23Vault organisation owner access.' },
        @{ value = '23pass-admins'; displayName = '23Pass Admins'; description = 'Full 23Pass product and team operations administrator access.' },
        @{ value = '23pass-developers'; displayName = '23Pass Developers'; description = 'Configure projects, Site Guard routes, SDK/API keys, Identity, Login/OIDC, and Identity Lab.' },
        @{ value = '23pass-identity-operators'; displayName = '23Pass Identity Operators'; description = 'Operate 23Pass Identity KYC verification sessions and webhook replays without secret key access.' },
        @{ value = '23pass-auditors'; displayName = '23Pass Auditors'; description = 'Read-only compliance access to Audit Logs, Cyber Insurance packs, Monitor PDFs, and team roster.' },
        @{ value = '23pass-sso-admins'; displayName = '23Pass SSO Admins'; description = 'Manage Enterprise SSO rollout, SAML certs, workspace login policy, OIDC apps, and non-privileged group mappings.' },
        @{ value = '23pass-billing-admins'; displayName = '23Pass Billing Admins'; description = 'Manage subscriptions, payment methods, GST invoices, and ecosystem add-on tiers.' },
        @{ value = '23pass-billing-viewers'; displayName = '23Pass Billing Viewers'; description = 'Read-only visibility into subscriptions, monthly usage, GST cost estimates, and Partner Fleet billing.' },
        @{ value = '23pass-members'; displayName = '23Pass Members'; description = 'Standard read-only 23Pass workspace member access (secret keys and PII redacted).' },
        @{ value = '23pass-verify-admins'; displayName = '23Verify Admins'; description = 'Administer 23Verify helpdesk caller verification and identity checks.' },
        @{ value = '23pass-verify-viewers'; displayName = '23Verify Viewers'; description = 'Read-only auditor access to 23Verify verification logs and reports.' },
        @{ value = '23pass-vault-admins'; displayName = '23Vault Admins'; description = 'Administer 23Vault zero-knowledge document rooms and access policies.' },
        @{ value = '23pass-vault-viewers'; displayName = '23Vault Viewers'; description = 'Read-only access to authorised 23Vault document rooms.' },
        @{ value = '23pass-aml-admins'; displayName = '23AML Admins'; description = 'Administer 23AML compliance checks, DVS workflows, and AUSTRAC reporting.' },
        @{ value = '23pass-aml-viewers'; displayName = '23AML Viewers'; description = 'Read-only auditor access to 23AML compliance cases and reports.' }
    )

    $escapedName = ConvertTo-23PassODataString -Value $effectiveName
    $existingApps = Invoke-23PassGraphRequest -Method 'GET' -Uri "applications?`$filter=displayName eq '$escapedName'&`$select=id,appId,displayName,appRoles"

    $existingRoleIdByValue = @{}
    $existingApp = $null
    if ($null -ne $existingApps -and $null -ne $existingApps.value -and $existingApps.value.Count -gt 0) {
        $existingApp = $existingApps.value[0]
        if ($null -ne $existingApp.appRoles) {
            foreach ($role in $existingApp.appRoles) {
                if (-not [string]::IsNullOrWhiteSpace($role.value)) {
                    $existingRoleIdByValue[$role.value] = $role.id
                }
            }
        }
    }

    $appRolesPayload = @(
        foreach ($roleSpec in $desiredRoles) {
            $roleId = if ($existingRoleIdByValue.ContainsKey($roleSpec.value)) {
                $existingRoleIdByValue[$roleSpec.value]
            } else {
                [guid]::NewGuid().ToString()
            }
            @{
                id                 = $roleId
                allowedMemberTypes = @('User')
                displayName        = $roleSpec.displayName
                description        = $roleSpec.description
                isEnabled          = $true
                value              = $roleSpec.value
            }
        }
    )

    $tags = @('WindowsAzureActiveDirectoryIntegratedApp')
    if ($Protocol -eq 'saml') {
        $tags += 'WindowsAzureActiveDirectoryCustomSingleSignOnApplication'
    }
    if ($HideFromMyApps) {
        $tags += 'HideApp'
    }

    $appPayload = @{
        displayName            = $effectiveName
        signInAudience         = 'AzureADMyOrg'
        groupMembershipClaims  = $GroupMembershipClaims
        tags                   = $tags
        requiredResourceAccess = @()
        web                    = @{
            homePageUrl  = if ($Protocol -eq 'oidc') { $oidcInitiateUri } else { $samlStartUrl }
            redirectUris = @(if ($Protocol -eq 'oidc') { $oidcRedirectUri } else { $samlAcsUrl })
            logoutUrl    = $logoutUrl
        }
        appRoles               = $appRolesPayload
    }

    $appObjectId = $null
    $clientId = $null
    $action = 'WhatIf'

    if ($null -ne $existingApp) {
        $appObjectId = $existingApp.id
        $clientId = $existingApp.appId
        if ($PSCmdlet.ShouldProcess("Entra SSO App '$effectiveName' ($clientId)", 'Update')) {
            $null = Invoke-23PassGraphRequest -Method 'PATCH' -Uri "applications/$appObjectId" -Body $appPayload
            $action = 'Updated'
        }
    } else {
        if ($PSCmdlet.ShouldProcess("Entra SSO App '$effectiveName'", 'Create')) {
            $createdApp = Invoke-23PassGraphRequest -Method 'POST' -Uri 'applications' -Body $appPayload
            $appObjectId = $createdApp.id
            $clientId = $createdApp.appId
            $action = 'Created'
        }
    }

    # Ensure Service Principal exists and has SSO mode / loginUrl configured
    $spObjectId = $null
    if (-not [string]::IsNullOrWhiteSpace($clientId)) {
        $existingSp = Invoke-23PassGraphRequest -Method 'GET' -Uri "servicePrincipals?`$filter=appId eq '$clientId'&`$select=id,appId"
        $spBody = @{
            appRoleAssignmentRequired = $RequireAssignment
            preferredSingleSignOnMode = $Protocol
            loginUrl                  = if ($Protocol -eq 'oidc') { $oidcInitiateUri } else { $samlStartUrl }
            tags                      = $tags
        }

        if ($null -ne $existingSp -and $null -ne $existingSp.value -and $existingSp.value.Count -gt 0) {
            $spObjectId = $existingSp.value[0].id
            if ($PSCmdlet.ShouldProcess("Entra Enterprise App '$effectiveName' ($spObjectId)", 'Update')) {
                $null = Invoke-23PassGraphRequest -Method 'PATCH' -Uri "servicePrincipals/$spObjectId" -Body $spBody
            }
        } elseif ($PSCmdlet.ShouldProcess("Entra Enterprise App '$effectiveName'", 'Create')) {
            $spBody['appId'] = $clientId
            $createdSp = Invoke-23PassGraphRequest -Method 'POST' -Uri 'servicePrincipals' -Body $spBody -MaxRetries 5 -RetryDelaySeconds 2
            $spObjectId = $createdSp.id
        }
    }

    # Optional secretless Workload Identity Federation credential for OIDC
    $wifConfigured = $false
    if ($Protocol -eq 'oidc' -and -not [string]::IsNullOrWhiteSpace($WorkloadIdentitySubject) -and -not [string]::IsNullOrWhiteSpace($appObjectId)) {
        $existingFics = Invoke-23PassGraphRequest -Method 'GET' -Uri "applications/$appObjectId/federatedIdentityCredentials" -MaxRetries 3 -RetryDelaySeconds 2
        $matchingFic = if ($null -ne $existingFics -and $null -ne $existingFics.value) {
            $existingFics.value | Where-Object { $_.name -eq '23Pass-WIF-OIDC' } | Select-Object -First 1
        } else {
            $null
        }

        $ficBody = @{
            name        = '23Pass-WIF-OIDC'
            issuer      = $WifIssuer
            subject     = $WorkloadIdentitySubject
            audiences   = @($WifAudience)
            description = 'Keyless OIDC client authentication from 23Pass runtime.'
        }

        if ($null -ne $matchingFic) {
            if ($PSCmdlet.ShouldProcess("Federated Identity Credential '23Pass-WIF-OIDC' on '$effectiveName'", 'Update')) {
                $null = Invoke-23PassGraphRequest -Method 'PATCH' -Uri "applications/$appObjectId/federatedIdentityCredentials/$($matchingFic.id)" -Body $ficBody -MaxRetries 3 -RetryDelaySeconds 2
                $wifConfigured = $true
            }
        } elseif ($PSCmdlet.ShouldProcess("Federated Identity Credential '23Pass-WIF-OIDC' on '$effectiveName'", 'Create')) {
            $null = Invoke-23PassGraphRequest -Method 'POST' -Uri "applications/$appObjectId/federatedIdentityCredentials" -Body $ficBody -MaxRetries 5 -RetryDelaySeconds 2
            $wifConfigured = $true
        }
    }

    $roleMap = @{}
    foreach ($r in $appRolesPayload) {
        $roleMap[$r.value] = $r.id
    }

    return [pscustomobject]@{
        Action                      = $action
        EntraTenantId               = $tenantId
        DisplayName                 = $effectiveName
        Protocol                    = $Protocol
        ApplicationObjectId         = $appObjectId
        ClientId                    = $clientId
        ServicePrincipalObjectId    = $spObjectId
        OidcIssuerUrl               = if ($tenantId) { "https://login.microsoftonline.com/$tenantId/v2.0" } else { $null }
        WorkloadIdentityConfigured  = $wifConfigured
        GraphApiPermissionsCount    = 0
        AppRoles                    = $roleMap
        Endpoints                   = [pscustomobject]@{
            DirectSsoUrl    = "$Pass23AppOrigin/admin?org=$OrgSlug"
            OidcRedirectUri = $oidcRedirectUri
            OidcInitiateUri = $oidcInitiateUri
            SamlEntityId    = $samlEntityId
            SamlAcsUrl      = $samlAcsUrl
            SamlMetadataUrl = $samlEntityId
            SamlStartUrl    = $samlStartUrl
            ScimBaseUrl     = $scimBaseUrl
        }
    }
}
