function Invoke-23PassGdapFleetRollout {
    <#
    .SYNOPSIS
        Orchestrates multi-tenant 23Pass, 23Verify, and 23Vault deployment across MSP client tenants via GDAP.

    .DESCRIPTION
        Reads a CSV manifest of client tenants (or discovers active Microsoft GDAP delegatedAdminRelationships)
        and connects to each tenant sequentially to run readiness checks, configure 23Pass Entra EAM, optionally
        deploy secretless Entra SSO, My Apps launcher tiles, and Report-Only Conditional Access policies.

        Failures on a single tenant are captured cleanly so the rest of the MSP fleet completes uninterrupted.

    .EXAMPLE
        Invoke-23PassGdapFleetRollout -CsvPath ./templates/cipp/gdap-tenants.sample.csv -WhatIf
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    [OutputType([pscustomobject[]])]
    param(
        [Parameter(ParameterSetName = 'Csv', Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$CsvPath,

        [Parameter(ParameterSetName = 'Gdap', Mandatory)]
        [switch]$DiscoverFromGdap,

        [Parameter(ParameterSetName = 'Gdap')]
        [hashtable]$TenantOverrides = @{},

        [Parameter()]
        [string]$DefaultPass23ClientId,

        [Parameter()]
        [string]$DefaultExistingEntraAppId,

        [Parameter()]
        [string[]]$Scopes = @(
            'Application.ReadWrite.All',
            'DelegatedPermissionGrant.ReadWrite.All',
            'Policy.Read.All',
            'Policy.ReadWrite.AuthenticationMethod',
            'Policy.ReadWrite.ConditionalAccess',
            'Organization.Read.All'
        ),

        [Parameter()]
        [string]$ReportPath
    )

    $targets = @()

    if ($PSCmdlet.ParameterSetName -eq 'Csv') {
        if (-not (Test-Path -Path $CsvPath)) {
            throw "Tenant manifest CSV not found at '$CsvPath'."
        }
        $rows = @(Import-Csv -Path $CsvPath)
        foreach ($row in $rows) {
            if ([string]::IsNullOrWhiteSpace($row.TenantId)) { continue }
            $targets += [pscustomobject]@{
                TenantId                = $row.TenantId.Trim()
                TenantName              = if ($row.PSObject.Properties['TenantName'] -and -not [string]::IsNullOrWhiteSpace($row.TenantName)) { $row.TenantName.Trim() } else { $row.TenantId.Trim() }
                Pass23ClientId          = if ($row.PSObject.Properties['Pass23ClientId'] -and -not [string]::IsNullOrWhiteSpace($row.Pass23ClientId)) { $row.Pass23ClientId.Trim() } else { $DefaultPass23ClientId }
                ExistingEntraAppId      = if ($row.PSObject.Properties['ExistingEntraAppId'] -and -not [string]::IsNullOrWhiteSpace($row.ExistingEntraAppId)) { $row.ExistingEntraAppId.Trim() } else { $DefaultExistingEntraAppId }
                OrgSlug                 = if ($row.PSObject.Properties['OrgSlug']) { $row.OrgSlug.Trim() } else { '' }
                WorkloadIdentitySubject = if ($row.PSObject.Properties['WorkloadIdentitySubject']) { $row.WorkloadIdentitySubject.Trim() } else { '' }
                PilotGroupId            = if ($row.PSObject.Properties['PilotGroupId']) { $row.PilotGroupId.Trim() } else { '' }
                BreakGlassGroupId       = if ($row.PSObject.Properties['BreakGlassGroupId']) { $row.BreakGlassGroupId.Trim() } else { '' }
                EnableSso               = ($row.PSObject.Properties['EnableSso'] -and $row.EnableSso -match '^(true|1|yes)$')
                EnableConditionalAccess = ($row.PSObject.Properties['EnableConditionalAccess'] -and $row.EnableConditionalAccess -match '^(true|1|yes)$')
                EnableMyAppsTiles       = ($row.PSObject.Properties['EnableMyAppsTiles'] -and $row.EnableMyAppsTiles -match '^(true|1|yes)$')
            }
        }
    } elseif ($DiscoverFromGdap) {
        $gdapResp = Invoke-23PassGraphRequest -Method 'GET' -Uri "tenantRelationships/delegatedAdminRelationships?`$filter=status eq 'active'&`$select=id,displayName,customer"
        if ($null -ne $gdapResp -and $null -ne $gdapResp.value) {
            foreach ($rel in $gdapResp.value) {
                $custTenantId = if ($null -ne $rel.customer) { $rel.customer.tenantId } else { $null }
                if ([string]::IsNullOrWhiteSpace($custTenantId)) { continue }
                $override = if ($TenantOverrides.ContainsKey($custTenantId)) { $TenantOverrides[$custTenantId] } else { @{} }
                $targets += [pscustomobject]@{
                    TenantId                = $custTenantId
                    TenantName              = if ($null -ne $rel.customer -and -not [string]::IsNullOrWhiteSpace($rel.customer.displayName)) { $rel.customer.displayName } else { $custTenantId }
                    Pass23ClientId          = if ($override.ContainsKey('Pass23ClientId')) { $override['Pass23ClientId'] } else { $DefaultPass23ClientId }
                    ExistingEntraAppId      = if ($override.ContainsKey('ExistingEntraAppId')) { $override['ExistingEntraAppId'] } else { $DefaultExistingEntraAppId }
                    OrgSlug                 = if ($override.ContainsKey('OrgSlug')) { $override['OrgSlug'] } else { '' }
                    WorkloadIdentitySubject = if ($override.ContainsKey('WorkloadIdentitySubject')) { $override['WorkloadIdentitySubject'] } else { '' }
                    PilotGroupId            = if ($override.ContainsKey('PilotGroupId')) { $override['PilotGroupId'] } else { '' }
                    BreakGlassGroupId       = if ($override.ContainsKey('BreakGlassGroupId')) { $override['BreakGlassGroupId'] } else { '' }
                    EnableSso               = [bool]($override.ContainsKey('EnableSso') -and $override['EnableSso'])
                    EnableConditionalAccess = [bool]($override.ContainsKey('EnableConditionalAccess') -and $override['EnableConditionalAccess'])
                    EnableMyAppsTiles       = [bool]($override.ContainsKey('EnableMyAppsTiles') -and $override['EnableMyAppsTiles'])
                }
            }
        }
    }

    $results = @()

    foreach ($target in $targets) {
        $tenantResult = [pscustomobject]@{
            TenantId          = $target.TenantId
            TenantName        = $target.TenantName
            Status            = 'Skipped'
            Readiness         = $null
            EamResult         = $null
            SsoResult         = $null
            ConditionalAccess = $null
            MyAppsTiles       = $null
            Error             = $null
            TimestampUtc      = (Get-Date).ToUniversalTime().ToString('o')
        }

        try {
            if ($PSCmdlet.ShouldProcess("Tenant '$($target.TenantName)' ($($target.TenantId))", 'Connect and deploy 23Pass baseline')) {
                if (Get-Command -Name 'Connect-MgGraph' -ErrorAction SilentlyContinue) {
                    $null = Connect-MgGraph -TenantId $target.TenantId -Scopes $Scopes -NoWelcome -ErrorAction Stop
                }

                $tenantResult.Readiness = Test-23PassEntraReadiness

                if (-not [string]::IsNullOrWhiteSpace($target.Pass23ClientId)) {
                    $eamParams = @{
                        Pass23ClientId = $target.Pass23ClientId
                    }
                    if (-not [string]::IsNullOrWhiteSpace($target.ExistingEntraAppId)) {
                        $eamParams['ExistingEntraAppId'] = $target.ExistingEntraAppId
                    }
                    if (-not [string]::IsNullOrWhiteSpace($target.PilotGroupId)) {
                        $eamParams['IncludeGroupId'] = @($target.PilotGroupId)
                    } else {
                        $eamParams['IncludeAllUsers'] = $true
                    }
                    if (-not [string]::IsNullOrWhiteSpace($target.BreakGlassGroupId)) {
                        $eamParams['ExcludeGroupId'] = @($target.BreakGlassGroupId)
                    }

                    $tenantResult.EamResult = Enable-23PassEntraEam @eamParams
                }

                if ($target.EnableSso -and -not [string]::IsNullOrWhiteSpace($target.OrgSlug)) {
                    $ssoParams = @{
                        OrgSlug = $target.OrgSlug
                    }
                    if (-not [string]::IsNullOrWhiteSpace($target.WorkloadIdentitySubject)) {
                        $ssoParams['WorkloadIdentitySubject'] = $target.WorkloadIdentitySubject
                    }
                    $tenantResult.SsoResult = Enable-23PassEntraSso @ssoParams
                }

                if ($target.EnableMyAppsTiles) {
                    $tileParams = @{
                        Products = @('23Pass', '23Verify', '23Vault')
                    }
                    if (-not [string]::IsNullOrWhiteSpace($target.OrgSlug)) {
                        $tileParams['OrgSlug'] = $target.OrgSlug
                    }
                    $tenantResult.MyAppsTiles = New-23PassMyAppsTile @tileParams
                }

                if ($target.EnableConditionalAccess) {
                    $caParams = @{
                        State = 'enabledForReportingButNotEnforced'
                    }
                    if (-not [string]::IsNullOrWhiteSpace($target.PilotGroupId)) {
                        $caParams['IncludeGroupId'] = @($target.PilotGroupId)
                    } else {
                        $caParams['IncludeAllUsers'] = $true
                    }
                    if (-not [string]::IsNullOrWhiteSpace($target.BreakGlassGroupId)) {
                        $caParams['ExcludeGroupId'] = @($target.BreakGlassGroupId)
                    }
                    $tenantResult.ConditionalAccess = New-23PassConditionalAccessPolicy @caParams
                }

                $tenantResult.Status = 'Succeeded'
            } else {
                $tenantResult.Status = 'WhatIf'
            }
        } catch {
            $tenantResult.Status = 'Failed'
            $tenantResult.Error = $_.Exception.Message
            Write-Warning "Tenant '$($target.TenantName)' ($($target.TenantId)) failed: $($_.Exception.Message)"
        }

        $results += $tenantResult
    }

    if (-not [string]::IsNullOrWhiteSpace($ReportPath)) {
        if ($PSCmdlet.ShouldProcess("Rollout report '$ReportPath'", 'Write JSON')) {
            $results | ConvertTo-Json -Depth 10 | Set-Content -Path $ReportPath -Encoding UTF8
        }
    }

    return $results
}
