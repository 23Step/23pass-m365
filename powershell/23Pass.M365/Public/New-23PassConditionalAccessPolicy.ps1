function New-23PassConditionalAccessPolicy {
    <#
    .SYNOPSIS
        Creates or updates a break-glass-safe Microsoft Entra Conditional Access policy for 23Pass External MFA.

    .DESCRIPTION
        Defaults to Report-Only mode (enabledForReportingButNotEnforced) and refuses to set State to 'enabled'
        unless at least one break-glass user or group exclusion is supplied (or -AllowNoBreakGlassExclusion is set).

        Uses the standard 'mfa' built-in grant control (Require multifactor authentication), which is natively
        satisfied by Microsoft Entra External Authentication Methods (23Pass 3FA/4FA).

    .EXAMPLE
        New-23PassConditionalAccessPolicy -IncludeGroupId '<pilot-group-guid>' -ExcludeGroupId '<break-glass-group-guid>' -WhatIf
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    [OutputType([pscustomobject])]
    param(
        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string]$DisplayName = '23Pass - Require Verified MFA (Entra EAM)',

        [Parameter()]
        [ValidateSet('enabledForReportingButNotEnforced', 'enabled', 'disabled')]
        [string]$State = 'enabledForReportingButNotEnforced',

        [Parameter()]
        [switch]$IncludeAllUsers,

        [Parameter()]
        [string[]]$IncludeGroupId = @(),

        [Parameter()]
        [string[]]$IncludeRoleId = @(),

        [Parameter()]
        [string[]]$ExcludeUserId = @(),

        [Parameter()]
        [string[]]$ExcludeGroupId = @(),

        [Parameter()]
        [string[]]$IncludeApplication = @('Office365'),

        [Parameter()]
        [string[]]$ExcludeApplication = @(),

        [Parameter()]
        [ValidateSet('all', 'browser', 'mobileAppsAndDesktopClients', 'exchangeActiveSync', 'other')]
        [string[]]$ClientAppType = @('browser', 'mobileAppsAndDesktopClients'),

        [Parameter()]
        [ValidateRange(1, 240)]
        [Nullable[int]]$SignInFrequencyHours = $null,

        [Parameter()]
        [switch]$AllowNoBreakGlassExclusion
    )

    $hasIncludeTarget = $IncludeAllUsers -or ($IncludeGroupId.Count -gt 0) -or ($IncludeRoleId.Count -gt 0)
    if (-not $hasIncludeTarget) {
        throw 'Specify at least one target via -IncludeAllUsers, -IncludeGroupId, or -IncludeRoleId.'
    }

    $hasBreakGlass = ($ExcludeUserId.Count -gt 0) -or ($ExcludeGroupId.Count -gt 0)
    if ($State -eq 'enabled' -and -not $hasBreakGlass -and -not $AllowNoBreakGlassExclusion) {
        throw 'Refusing to enforce Conditional Access policy without break-glass exclusions. Provide -ExcludeUserId or -ExcludeGroupId, use Report-Only mode, or pass -AllowNoBreakGlassExclusion.'
    }

    $policyBody = @{
        displayName   = $DisplayName
        state         = $State
        conditions    = @{
            clientAppTypes = @($ClientAppType)
            applications   = @{
                includeApplications = @($IncludeApplication)
                excludeApplications = @($ExcludeApplication)
            }
            users          = @{
                includeUsers  = if ($IncludeAllUsers) { @('All') } else { @() }
                includeGroups = @($IncludeGroupId)
                includeRoles  = @($IncludeRoleId)
                excludeUsers  = @($ExcludeUserId)
                excludeGroups = @($ExcludeGroupId)
                excludeRoles  = @()
            }
        }
        grantControls = @{
            operator        = 'OR'
            builtInControls = @('mfa')
        }
    }

    if ($null -ne $SignInFrequencyHours) {
        $policyBody['sessionControls'] = @{
            signInFrequency = @{
                value     = [int]$SignInFrequencyHours
                type      = 'hours'
                isEnabled = $true
            }
        }
    }

    $escapedName = ConvertTo-23PassODataString -Value $DisplayName
    $existing = Invoke-23PassGraphRequest -Method 'GET' -Uri "identity/conditionalAccess/policies?`$filter=displayName eq '$escapedName'&`$select=id,displayName,state"

    $policyId = $null
    $action = 'WhatIf'

    if ($null -ne $existing -and $null -ne $existing.value -and $existing.value.Count -gt 0) {
        $policyId = $existing.value[0].id
        if ($PSCmdlet.ShouldProcess("Conditional Access Policy '$DisplayName' ($policyId) [State=$State]", 'Update')) {
            $null = Invoke-23PassGraphRequest -Method 'PATCH' -Uri "identity/conditionalAccess/policies/$policyId" -Body $policyBody
            $action = 'Updated'
        }
    } else {
        if ($PSCmdlet.ShouldProcess("Conditional Access Policy '$DisplayName' [State=$State]", 'Create')) {
            $created = Invoke-23PassGraphRequest -Method 'POST' -Uri 'identity/conditionalAccess/policies' -Body $policyBody
            $policyId = $created.id
            $action = 'Created'
        }
    }

    return [pscustomobject]@{
        Action                = $action
        PolicyId              = $policyId
        DisplayName           = $DisplayName
        State                 = $State
        IncludedApplications  = $IncludeApplication
        BreakGlassExcluded    = $hasBreakGlass
        SignInFrequencyHours  = $SignInFrequencyHours
    }
}
