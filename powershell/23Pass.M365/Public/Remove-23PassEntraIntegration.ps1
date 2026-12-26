function Remove-23PassEntraIntegration {
    <#
    .SYNOPSIS
        Cleanly rolls back 23Pass External MFA, SSO, Conditional Access, and My Apps tiles from Microsoft Entra ID.

    .DESCRIPTION
        Locates and removes matching 23Pass External Authentication Method configurations, Conditional Access
        policies, Entra SSO applications, and optional My Apps launcher tiles. Fully supports -WhatIf and -Confirm.

    .EXAMPLE
        Remove-23PassEntraIntegration -EamDisplayName '23Pass Verified 3FA' -ConditionalAccessDisplayName '23Pass - Require Verified MFA (Entra EAM)' -WhatIf
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    [OutputType([pscustomobject])]
    param(
        [Parameter()]
        [string]$EamDisplayName = '23Pass Verified 3FA',

        [Parameter()]
        [string]$EamAppDisplayName = '23Pass External Authentication Method',

        [Parameter()]
        [string]$SsoDisplayName,

        [Parameter()]
        [string]$ConditionalAccessDisplayName,

        [Parameter()]
        [string[]]$MyAppsDisplayName = @(),

        [Parameter()]
        [switch]$IncludeEamAppRegistration
    )

    $removed = @()

    # 1. Remove External Authentication Method configuration
    if (-not [string]::IsNullOrWhiteSpace($EamDisplayName)) {
        $allAuthMethods = Get-23PassAuthMethodConfiguration
        $matchingEams = @(
            $allAuthMethods | Where-Object {
                $_.'@odata.type' -eq '#microsoft.graph.externalAuthenticationMethodConfiguration' -and $_.displayName -eq $EamDisplayName
            }
        )
        foreach ($eam in $matchingEams) {
            if ($PSCmdlet.ShouldProcess("Entra EAM Policy '$($eam.displayName)' ($($eam.id))", 'Remove')) {
                try {
                    $null = Invoke-23PassGraphRequest -Method 'DELETE' -Uri "policies/authenticationMethodsPolicy/authenticationMethodConfigurations/$($eam.id)"
                    $removed += [pscustomobject]@{ ResourceType = 'ExternalAuthenticationMethod'; DisplayName = $eam.displayName; Id = $eam.id }
                } catch {
                    if ($_.Exception.Message -notmatch 'NotFound|Request_ResourceNotFound|404') { throw }
                }
            }
        }
    }

    # 2. Remove Conditional Access policy
    if (-not [string]::IsNullOrWhiteSpace($ConditionalAccessDisplayName)) {
        $escapedCa = ConvertTo-23PassODataString -Value $ConditionalAccessDisplayName
        $caResp = Invoke-23PassGraphRequest -Method 'GET' -Uri "identity/conditionalAccess/policies?`$filter=displayName eq '$escapedCa'&`$select=id,displayName"
        if ($null -ne $caResp -and $null -ne $caResp.value) {
            foreach ($pol in $caResp.value) {
                if ($PSCmdlet.ShouldProcess("Conditional Access Policy '$($pol.displayName)' ($($pol.id))", 'Remove')) {
                    try {
                        $null = Invoke-23PassGraphRequest -Method 'DELETE' -Uri "identity/conditionalAccess/policies/$($pol.id)"
                        $removed += [pscustomobject]@{ ResourceType = 'ConditionalAccessPolicy'; DisplayName = $pol.displayName; Id = $pol.id }
                    } catch {
                        if ($_.Exception.Message -notmatch 'NotFound|Request_ResourceNotFound|404') { throw }
                    }
                }
            }
        }
    }

    # 3. Remove Applications (optional EAM app, SSO app, and My Apps tiles)
    $appNamesToRemove = @()
    if ($IncludeEamAppRegistration -and -not [string]::IsNullOrWhiteSpace($EamAppDisplayName)) {
        $appNamesToRemove += $EamAppDisplayName
    }
    if (-not [string]::IsNullOrWhiteSpace($SsoDisplayName)) {
        $appNamesToRemove += $SsoDisplayName
    }
    foreach ($tileName in $MyAppsDisplayName) {
        if (-not [string]::IsNullOrWhiteSpace($tileName)) {
            $appNamesToRemove += $tileName
        }
    }

    foreach ($appName in ($appNamesToRemove | Select-Object -Unique)) {
        $escapedApp = ConvertTo-23PassODataString -Value $appName
        $appsResp = Invoke-23PassGraphRequest -Method 'GET' -Uri "applications?`$filter=displayName eq '$escapedApp'&`$select=id,appId,displayName"
        if ($null -ne $appsResp -and $null -ne $appsResp.value) {
            foreach ($app in $appsResp.value) {
                if ($PSCmdlet.ShouldProcess("Entra App Registration '$($app.displayName)' ($($app.appId))", 'Remove')) {
                    try {
                        $null = Invoke-23PassGraphRequest -Method 'DELETE' -Uri "applications/$($app.id)"
                        $removed += [pscustomobject]@{ ResourceType = 'Application'; DisplayName = $app.displayName; Id = $app.id }
                    } catch {
                        if ($_.Exception.Message -notmatch 'NotFound|Request_ResourceNotFound|404') { throw }
                    }
                }
            }
        }
    }

    return [pscustomobject]@{
        RemovedCount = $removed.Count
        Removed      = $removed
    }
}
