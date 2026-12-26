function New-23PassMyAppsTile {
    <#
    .SYNOPSIS
        Creates Microsoft 365 App Launcher / Entra My Apps tiles for 23Pass, 23Verify, and 23Vault.

    .DESCRIPTION
        Idempotently provisions linked Microsoft Entra Enterprise Applications so end users and helpdesk
        technicians can launch 23Pass, 23Verify, and 23Vault directly from myapplications.microsoft.com
        and the Microsoft 365 App Launcher.

    .EXAMPLE
        New-23PassMyAppsTile -Products @('23Pass', '23Verify', '23Vault') -OrgSlug 'acme-au' -WhatIf
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    [OutputType([pscustomobject[]])]
    param(
        [Parameter()]
        [ValidateSet('23Pass', '23Verify', '23Vault')]
        [string[]]$Products = @('23Pass', '23Verify', '23Vault'),

        [Parameter()]
        [ValidatePattern('^[a-z0-9][a-z0-9-]{0,62}[a-z0-9]$')]
        [string]$OrgSlug,

        [Parameter()]
        [ValidatePattern('^https://')]
        [string]$Pass23Url = 'https://app.23pass.com.au/admin',

        [Parameter()]
        [ValidatePattern('^https://')]
        [string]$VerifyUrl = 'https://www.23verify.com.au/app',

        [Parameter()]
        [ValidatePattern('^https://')]
        [string]$VaultUrl = 'https://www.23vault.com.au/app',

        [Parameter()]
        [string]$NamePrefix = ''
    )

    $effectivePass23Url = if (-not [string]::IsNullOrWhiteSpace($OrgSlug) -and $Pass23Url -notmatch '\?org=') {
        "${Pass23Url}?org=$OrgSlug"
    } else {
        $Pass23Url
    }

    $catalog = @{
        '23Pass'   = @{
            DisplayName = "${NamePrefix}23Pass"
            Url         = $effectivePass23Url
            Description = '23Pass verified identity and MFA portal.'
        }
        '23Verify' = @{
            DisplayName = "${NamePrefix}23Verify"
            Url         = $VerifyUrl
            Description = '23Verify helpdesk caller verification and identity portal.'
        }
        '23Vault'  = @{
            DisplayName = "${NamePrefix}23Vault"
            Url         = $VaultUrl
            Description = '23Vault zero-knowledge encrypted document vault.'
        }
    }

    $results = @()

    foreach ($product in ($Products | Select-Object -Unique)) {
        $spec = $catalog[$product]
        $displayName = $spec.DisplayName
        $escapedName = ConvertTo-23PassODataString -Value $displayName

        $existingApps = Invoke-23PassGraphRequest -Method 'GET' -Uri "applications?`$filter=displayName eq '$escapedName'&`$select=id,appId,displayName"
        $appObjectId = $null
        $clientId = $null
        $action = 'WhatIf'

        $appBody = @{
            displayName    = $displayName
            description    = $spec.Description
            signInAudience = 'AzureADMyOrg'
            tags           = @('WindowsAzureActiveDirectoryIntegratedApp')
            web            = @{
                homePageUrl = $spec.Url
            }
        }

        if ($null -ne $existingApps -and $null -ne $existingApps.value -and $existingApps.value.Count -gt 0) {
            $appObjectId = $existingApps.value[0].id
            $clientId = $existingApps.value[0].appId
            if ($PSCmdlet.ShouldProcess("Entra My Apps Tile '$displayName' ($clientId)", 'Update')) {
                $null = Invoke-23PassGraphRequest -Method 'PATCH' -Uri "applications/$appObjectId" -Body $appBody
                $action = 'Updated'
            }
        } else {
            if ($PSCmdlet.ShouldProcess("Entra My Apps Tile '$displayName'", 'Create')) {
                $createdApp = Invoke-23PassGraphRequest -Method 'POST' -Uri 'applications' -Body $appBody
                $appObjectId = $createdApp.id
                $clientId = $createdApp.appId
                $action = 'Created'
            }
        }

        $spObjectId = $null
        if (-not [string]::IsNullOrWhiteSpace($clientId)) {
            $existingSp = Invoke-23PassGraphRequest -Method 'GET' -Uri "servicePrincipals?`$filter=appId eq '$clientId'&`$select=id,appId"
            $spBody = @{
                appRoleAssignmentRequired = $false
                preferredSingleSignOnMode = 'notSupported'
                loginUrl                  = $spec.Url
                description               = $spec.Description
                tags                      = @('WindowsAzureActiveDirectoryIntegratedApp')
            }

            if ($null -ne $existingSp -and $null -ne $existingSp.value -and $existingSp.value.Count -gt 0) {
                $spObjectId = $existingSp.value[0].id
                if ($PSCmdlet.ShouldProcess("Service Principal for My Apps Tile '$displayName'", 'Update')) {
                    $null = Invoke-23PassGraphRequest -Method 'PATCH' -Uri "servicePrincipals/$spObjectId" -Body $spBody
                }
            } elseif ($PSCmdlet.ShouldProcess("Service Principal for My Apps Tile '$displayName'", 'Create')) {
                $spBody['appId'] = $clientId
                $createdSp = Invoke-23PassGraphRequest -Method 'POST' -Uri 'servicePrincipals' -Body $spBody -MaxRetries 5 -RetryDelaySeconds 2
                $spObjectId = $createdSp.id
            }
        }

        $results += [pscustomobject]@{
            Product                  = $product
            Action                   = $action
            DisplayName              = $displayName
            LaunchUrl                = $spec.Url
            ApplicationObjectId      = $appObjectId
            ClientId                 = $clientId
            ServicePrincipalObjectId = $spObjectId
        }
    }

    return $results
}
