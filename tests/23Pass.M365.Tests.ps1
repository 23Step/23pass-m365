#Requires -Version 5.1

BeforeAll {
    $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath '../powershell/23Pass.M365/23Pass.M365.psd1'
    Import-Module -Name $manifestPath -Force
}

Describe '23Pass.M365 Module Manifest & Exports' {
    It 'passes Test-ModuleManifest cleanly' {
        $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath '../powershell/23Pass.M365/23Pass.M365.psd1'
        $manifest = Test-ModuleManifest -Path $manifestPath -ErrorAction Stop
        $manifest.Version.ToString() | Should -Be '1.1.0'
    }

    It 'exports all 7 expected public cmdlets' {
        $exported = (Get-Module -Name '23Pass.M365').ExportedCommands.Keys
        $expected = @(
            'Enable-23PassEntraEam',
            'Enable-23PassEntraSso',
            'New-23PassConditionalAccessPolicy',
            'New-23PassMyAppsTile',
            'Invoke-23PassGdapFleetRollout',
            'Test-23PassEntraReadiness',
            'Remove-23PassEntraIntegration'
        )
        foreach ($cmd in $expected) {
            $exported | Should -Contain $cmd
        }
    }
}

Describe 'Enable-23PassEntraEam' {
    It 'requires -IncludeAllUsers or -IncludeGroupId' {
        { Enable-23PassEntraEam -Pass23ClientId 'oidc_live_test' } | Should -Throw '*IncludeAllUsers*'
    }

    It 'creates Entra App Registration, SP, consent grant, and v1.0 EAM policy with expected Graph payload' {
        $script:eamPostedBody = $null

        Mock -ModuleName '23Pass.M365' -CommandName 'Get-23PassGraphContextTenantId' -MockWith { 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa' }
        Mock -ModuleName '23Pass.M365' -CommandName 'Invoke-23PassGraphRequest' -MockWith {
            param($Method, $Uri, $Body)
            if ($Method -eq 'GET' -and $Uri -like 'applications*') { return [pscustomobject]@{ value = @() } }
            if ($Method -eq 'POST' -and $Uri -eq 'applications') {
                return [pscustomobject]@{ id = 'app-obj-1'; appId = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb' }
            }
            if ($Method -eq 'GET' -and $Uri -like "servicePrincipals*bbbbbbbb*") { return [pscustomobject]@{ value = @() } }
            if ($Method -eq 'POST' -and $Uri -eq 'servicePrincipals') { return [pscustomobject]@{ id = 'sp-obj-1' } }
            if ($Method -eq 'GET' -and $Uri -like "servicePrincipals*00000003*") {
                return [pscustomobject]@{ value = @([pscustomobject]@{ id = 'msgraph-sp-1' }) }
            }
            if ($Method -eq 'GET' -and $Uri -like 'oauth2PermissionGrants*') { return [pscustomobject]@{ value = @() } }
            if ($Method -eq 'POST' -and $Uri -eq 'oauth2PermissionGrants') { return [pscustomobject]@{ id = 'grant-1' } }
            if ($Method -eq 'GET' -and $Uri -eq 'policies/authenticationMethodsPolicy') {
                return [pscustomobject]@{ authenticationMethodConfigurations = @() }
            }
            if ($Method -eq 'POST' -and $Uri -eq 'policies/authenticationMethodsPolicy/authenticationMethodConfigurations') {
                $script:eamPostedBody = $Body
                return [pscustomobject]@{ id = 'eam-cfg-1' }
            }
            throw "Unexpected Graph call: $Method $Uri"
        }

        $res = Enable-23PassEntraEam `
            -Pass23ClientId 'oidc_live_abc123' `
            -IncludeGroupId @('11111111-1111-4111-8111-111111111111') `
            -ExcludeGroupId @('22222222-2222-4222-8222-222222222222') `
            -Confirm:$false

        $res.Action | Should -Be 'Created'
        $res.EntraTenantId | Should -Be 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
        $res.EntraAppId | Should -Be 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'
        $res.EamConfigurationId | Should -Be 'eam-cfg-1'
        $res.AdminConsentGranted | Should -BeTrue
        $script:eamPostedBody.'@odata.type' | Should -Be '#microsoft.graph.externalAuthenticationMethodConfiguration'
        $script:eamPostedBody.openIdConnectSetting.clientId | Should -Be 'oidc_live_abc123'
        $script:eamPostedBody.openIdConnectSetting.discoveryUrl | Should -Be 'https://auth.23pass.com/.well-known/openid-configuration'
        $script:eamPostedBody.includeTargets[0].id | Should -Be '11111111-1111-4111-8111-111111111111'
        $script:eamPostedBody.excludeTargets[0].id | Should -Be '22222222-2222-4222-8222-222222222222'
    }

    It 'does not perform mutating calls when -WhatIf is supplied' {
        Mock -ModuleName '23Pass.M365' -CommandName 'Get-23PassGraphContextTenantId' -MockWith { 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa' }
        Mock -ModuleName '23Pass.M365' -CommandName 'Invoke-23PassGraphRequest' -MockWith {
            param($Method, $Uri)
            if ($Method -ne 'GET') { throw "Mutating call $Method $Uri should not run under -WhatIf" }
            if ($Uri -eq 'policies/authenticationMethodsPolicy') { return [pscustomobject]@{ authenticationMethodConfigurations = @() } }
            return [pscustomobject]@{ value = @() }
        }

        $res = Enable-23PassEntraEam -Pass23ClientId 'oidc_live_whatif' -IncludeAllUsers -WhatIf
        $res.Action | Should -Be 'WhatIf'
    }

    It 'updates an existing EAM configuration idempotently via PATCH' {
        $script:eamPatchedUri = $null
        $script:eamPatchedBody = $null

        Mock -ModuleName '23Pass.M365' -CommandName 'Get-23PassGraphContextTenantId' -MockWith { 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa' }
        Mock -ModuleName '23Pass.M365' -CommandName 'Invoke-23PassGraphRequest' -MockWith {
            param($Method, $Uri, $Body)
            if ($Method -eq 'GET' -and $Uri -like 'applications*') {
                return [pscustomobject]@{ value = @([pscustomobject]@{ id = 'app-obj-1'; appId = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb' }) }
            }
            if ($Method -eq 'GET' -and $Uri -like 'servicePrincipals*bbbbbbbb*') {
                return [pscustomobject]@{ value = @([pscustomobject]@{ id = 'sp-obj-1' }) }
            }
            if ($Method -eq 'GET' -and $Uri -like 'servicePrincipals*00000003*') {
                return [pscustomobject]@{ value = @([pscustomobject]@{ id = 'msgraph-sp-1' }) }
            }
            if ($Method -eq 'GET' -and $Uri -like 'oauth2PermissionGrants*') {
                return [pscustomobject]@{ value = @([pscustomobject]@{ id = 'grant-1' }) }
            }
            if ($Method -eq 'GET' -and $Uri -eq 'policies/authenticationMethodsPolicy') {
                return [pscustomobject]@{
                    authenticationMethodConfigurations = @(
                        [pscustomobject]@{
                            '@odata.type'        = '#microsoft.graph.externalAuthenticationMethodConfiguration'
                            id                   = 'eam-existing-1'
                            displayName          = '23Pass Verified 3FA'
                            openIdConnectSetting = [pscustomobject]@{ clientId = 'oidc_live_abc123' }
                        }
                    )
                }
            }
            if ($Method -eq 'PATCH' -and $Uri -eq 'policies/authenticationMethodsPolicy/authenticationMethodConfigurations/eam-existing-1') {
                $script:eamPatchedUri = $Uri
                $script:eamPatchedBody = $Body
                return $null
            }
            throw "Unexpected Graph call: $Method $Uri"
        }

        $res = Enable-23PassEntraEam -Pass23ClientId 'oidc_live_abc123' -IncludeAllUsers -Confirm:$false
        $res.Action | Should -Be 'Updated'
        $res.EamConfigurationId | Should -Be 'eam-existing-1'
        $script:eamPatchedUri | Should -Be 'policies/authenticationMethodsPolicy/authenticationMethodConfigurations/eam-existing-1'
        $script:eamPatchedBody.includeTargets[0].id | Should -Be 'all_users'
    }
}

Describe 'Enable-23PassEntraSso' {
    It 'provisions zero Graph API permissions, all 15 Pass/Verify/Vault/AML App Roles, and WIF federated credential' {
        $script:ssoAppBody = $null
        $script:ficBody = $null

        Mock -ModuleName '23Pass.M365' -CommandName 'Get-23PassGraphContextTenantId' -MockWith { 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa' }
        Mock -ModuleName '23Pass.M365' -CommandName 'Invoke-23PassGraphRequest' -MockWith {
            param($Method, $Uri, $Body)
            if ($Method -eq 'GET' -and $Uri -like 'applications*') { return [pscustomobject]@{ value = @() } }
            if ($Method -eq 'POST' -and $Uri -eq 'applications') {
                $script:ssoAppBody = $Body
                return [pscustomobject]@{ id = 'sso-app-obj'; appId = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc' }
            }
            if ($Method -eq 'GET' -and $Uri -like 'servicePrincipals*') { return [pscustomobject]@{ value = @() } }
            if ($Method -eq 'POST' -and $Uri -eq 'servicePrincipals') { return [pscustomobject]@{ id = 'sso-sp-obj' } }
            if ($Method -eq 'POST' -and $Uri -eq 'applications/sso-app-obj/federatedIdentityCredentials') {
                $script:ficBody = $Body
                return [pscustomobject]@{ id = 'fic-1' }
            }
            return [pscustomobject]@{ value = @() }
        }

        $res = Enable-23PassEntraSso -OrgSlug 'acme-au' -WorkloadIdentitySubject '109876543210987654321' -Confirm:$false

        $res.Action | Should -Be 'Created'
        $res.GraphApiPermissionsCount | Should -Be 0
        $res.WorkloadIdentityConfigured | Should -BeTrue
        $script:ssoAppBody.requiredResourceAccess.Count | Should -Be 0
        $script:ssoAppBody.appRoles.Count | Should -Be 15
        $res.AppRoles.Keys | Should -Contain '23pass-developers'
        $res.AppRoles.Keys | Should -Contain '23pass-identity-operators'
        $res.AppRoles.Keys | Should -Contain '23pass-auditors'
        $res.AppRoles.Keys | Should -Contain '23pass-billing-viewers'
        $res.AppRoles.Keys | Should -Contain '23pass-verify-admins'
        $res.AppRoles.Keys | Should -Contain '23pass-verify-viewers'
        $res.AppRoles.Keys | Should -Contain '23pass-vault-admins'
        $res.AppRoles.Keys | Should -Contain '23pass-vault-viewers'
        $res.AppRoles.Keys | Should -Contain '23pass-aml-admins'
        $res.AppRoles.Keys | Should -Contain '23pass-aml-viewers'
        $script:ficBody.subject | Should -Be '109876543210987654321'
        $script:ficBody.issuer | Should -Be 'https://accounts.google.com'
    }
}

Describe 'New-23PassConditionalAccessPolicy' {
    It 'blocks State=enabled when no break-glass exclusions are supplied' {
        {
            New-23PassConditionalAccessPolicy `
                -State 'enabled' `
                -IncludeAllUsers `
                -Confirm:$false
        } | Should -Throw '*break-glass*'
    }

    It 'creates a report-only MFA policy using builtInControls = mfa by default' {
        $script:caBody = $null
        Mock -ModuleName '23Pass.M365' -CommandName 'Invoke-23PassGraphRequest' -MockWith {
            param($Method, $Uri, $Body)
            if ($Method -eq 'GET') { return [pscustomobject]@{ value = @() } }
            if ($Method -eq 'POST' -and $Uri -eq 'identity/conditionalAccess/policies') {
                $script:caBody = $Body
                return [pscustomobject]@{ id = 'ca-pol-1' }
            }
            throw "Unexpected call: $Method $Uri"
        }

        $res = New-23PassConditionalAccessPolicy `
            -IncludeGroupId @('11111111-1111-4111-8111-111111111111') `
            -ExcludeGroupId @('22222222-2222-4222-8222-222222222222') `
            -SignInFrequencyHours 12 `
            -Confirm:$false

        $res.Action | Should -Be 'Created'
        $res.State | Should -Be 'enabledForReportingButNotEnforced'
        $res.BreakGlassExcluded | Should -BeTrue
        $script:caBody.grantControls.builtInControls | Should -Contain 'mfa'
        $script:caBody.sessionControls.signInFrequency.value | Should -Be 12
    }
}

Describe 'New-23PassMyAppsTile' {
    It 'creates linked Entra My Apps tiles for 23Pass, 23Verify, and 23Vault' {
        Mock -ModuleName '23Pass.M365' -CommandName 'Invoke-23PassGraphRequest' -MockWith {
            param($Method, $Uri)
            if ($Method -eq 'GET') { return [pscustomobject]@{ value = @() } }
            if ($Method -eq 'POST' -and $Uri -eq 'applications') {
                return [pscustomobject]@{ id = [guid]::NewGuid().ToString(); appId = [guid]::NewGuid().ToString() }
            }
            if ($Method -eq 'POST' -and $Uri -eq 'servicePrincipals') {
                return [pscustomobject]@{ id = [guid]::NewGuid().ToString() }
            }
            throw "Unexpected call: $Method $Uri"
        }

        $tiles = New-23PassMyAppsTile -OrgSlug 'acme-au' -Confirm:$false
        $tiles.Count | Should -Be 3
        ($tiles | Where-Object { $_.Product -eq '23Pass' }).LaunchUrl | Should -Be 'https://app.23pass.com.au/admin?org=acme-au'
        ($tiles | Where-Object { $_.Product -eq '23Verify' }).LaunchUrl | Should -Be 'https://www.23verify.com.au/app'
        ($tiles | Where-Object { $_.Product -eq '23Vault' }).LaunchUrl | Should -Be 'https://www.23vault.com.au/app'
    }
}

Describe 'Test-23PassEntraReadiness' {
    It 'detects Entra P1/P2 licensing, Security Defaults conflict, and outputs Markdown cleanly' {
        Mock -ModuleName '23Pass.M365' -CommandName 'Invoke-23PassGraphRequest' -MockWith {
            param($Method, $Uri)
            if ($Uri -like 'organization*') {
                return [pscustomobject]@{ value = @([pscustomobject]@{ id = 'tenant-1'; displayName = 'Contoso AU' }) }
            }
            if ($Uri -like 'subscribedSkus*') {
                return [pscustomobject]@{ value = @([pscustomobject]@{ skuPartNumber = 'SPB'; capabilityStatus = 'Enabled' }) }
            }
            if ($Uri -eq 'policies/identitySecurityDefaultsEnforcementPolicy') {
                return [pscustomobject]@{ isEnabled = $true }
            }
            if ($Uri -eq 'policies/authenticationMethodsPolicy') {
                return [pscustomobject]@{ authenticationMethodConfigurations = @() }
            }
            if ($Uri -like 'identity/conditionalAccess/policies*') {
                return [pscustomobject]@{ value = @() }
            }
            throw "Unexpected call: $Method $Uri"
        }

        $obj = Test-23PassEntraReadiness
        $obj.ReadyForConditionalAccessEam | Should -BeTrue
        $obj.HasEntraPremiumLicense | Should -BeTrue
        $obj.SecurityDefaultsEnabled | Should -BeTrue
        $obj.Warnings.Count | Should -Be 1

        $md = Test-23PassEntraReadiness -OutputFormat Markdown
        $md | Should -Match 'Contoso AU'
        $md | Should -Match 'READY'
    }

    It 'reports a blocker and ACTION REQUIRED when no Entra ID P1/P2 license is present' {
        Mock -ModuleName '23Pass.M365' -CommandName 'Invoke-23PassGraphRequest' -MockWith {
            param($Method, $Uri)
            if ($Uri -like 'organization*') {
                return [pscustomobject]@{ value = @([pscustomobject]@{ id = 'tenant-free'; displayName = 'Fabrikam Free' }) }
            }
            if ($Uri -like 'subscribedSkus*') {
                return [pscustomobject]@{ value = @([pscustomobject]@{ skuPartNumber = 'O365_BUSINESS_ESSENTIALS'; capabilityStatus = 'Enabled' }) }
            }
            if ($Uri -eq 'policies/identitySecurityDefaultsEnforcementPolicy') {
                return [pscustomobject]@{ isEnabled = $false }
            }
            if ($Uri -eq 'policies/authenticationMethodsPolicy') {
                return [pscustomobject]@{ authenticationMethodConfigurations = @() }
            }
            if ($Uri -like 'identity/conditionalAccess/policies*') {
                return [pscustomobject]@{ value = @() }
            }
            throw "Unexpected call: $Method $Uri"
        }

        $obj = Test-23PassEntraReadiness
        $obj.HasEntraPremiumLicense | Should -BeFalse
        $obj.ReadyForConditionalAccessEam | Should -BeFalse
        $obj.Blockers.Count | Should -Be 1

        $md = Test-23PassEntraReadiness -OutputFormat Markdown
        $md | Should -Match 'ACTION REQUIRED'
    }
}

Describe 'Remove-23PassEntraIntegration' {
    It 'deletes matching EAM policy, CA policy, and apps cleanly' {
        Mock -ModuleName '23Pass.M365' -CommandName 'Invoke-23PassGraphRequest' -MockWith {
            param($Method, $Uri)
            if ($Method -eq 'GET' -and $Uri -eq 'policies/authenticationMethodsPolicy') {
                return [pscustomobject]@{
                    authenticationMethodConfigurations = @(
                        [pscustomobject]@{
                            '@odata.type' = '#microsoft.graph.externalAuthenticationMethodConfiguration'
                            id            = 'eam-del-1'
                            displayName   = '23Pass Verified 3FA'
                        }
                    )
                }
            }
            if ($Method -eq 'GET' -and $Uri -like 'identity/conditionalAccess/policies*') {
                return [pscustomobject]@{ value = @([pscustomobject]@{ id = 'ca-del-1'; displayName = '23Pass CA' }) }
            }
            if ($Method -eq 'GET' -and $Uri -like 'applications*') {
                return [pscustomobject]@{ value = @([pscustomobject]@{ id = 'app-del-1'; appId = 'app-client-1'; displayName = '23Pass (acme-au)' }) }
            }
            if ($Method -eq 'DELETE') { return $null }
            throw "Unexpected call: $Method $Uri"
        }

        $res = Remove-23PassEntraIntegration `
            -EamDisplayName '23Pass Verified 3FA' `
            -ConditionalAccessDisplayName '23Pass CA' `
            -SsoDisplayName '23Pass (acme-au)' `
            -Confirm:$false

        $res.RemovedCount | Should -Be 3
    }

    It 'removes the EAM App Registration only when -IncludeEamAppRegistration is specified' {
        $script:deletedUris = @()
        Mock -ModuleName '23Pass.M365' -CommandName 'Invoke-23PassGraphRequest' -MockWith {
            param($Method, $Uri)
            if ($Method -eq 'GET' -and $Uri -eq 'policies/authenticationMethodsPolicy') {
                return [pscustomobject]@{ authenticationMethodConfigurations = @() }
            }
            if ($Method -eq 'GET' -and $Uri -like 'applications*') {
                return [pscustomobject]@{ value = @([pscustomobject]@{ id = 'eam-app-obj-9'; appId = 'eam-app-client-9'; displayName = '23Pass External Authentication Method' }) }
            }
            if ($Method -eq 'DELETE') {
                $script:deletedUris += $Uri
                return $null
            }
            throw "Unexpected call: $Method $Uri"
        }

        $res = Remove-23PassEntraIntegration -IncludeEamAppRegistration -Confirm:$false
        $res.RemovedCount | Should -Be 1
        $script:deletedUris | Should -Contain 'applications/eam-app-obj-9'
    }
}

Describe 'Invoke-23PassGdapFleetRollout' {
    It 'dry-runs the sample CSV manifest under -WhatIf without mutating calls' {
        $sampleCsv = Join-Path -Path $PSScriptRoot -ChildPath '../templates/cipp/gdap-tenants.sample.csv'
        Mock -ModuleName '23Pass.M365' -CommandName 'Invoke-23PassGraphRequest' -MockWith {
            throw 'No Graph API calls should occur during CSV -WhatIf rollout'
        }

        $results = Invoke-23PassGdapFleetRollout -CsvPath $sampleCsv -WhatIf
        $results.Count | Should -BeGreaterThan 0
        foreach ($r in $results) {
            $r.Status | Should -Be 'WhatIf'
        }
    }

    It 'isolates per-tenant failures and writes a JSON rollout report via -ReportPath' {
        $csvPath = Join-Path -Path $TestDrive -ChildPath 'fleet.csv'
        $reportPath = Join-Path -Path $TestDrive -ChildPath 'report.json'
        @(
            'TenantId,TenantName,Pass23ClientId,OrgSlug,PilotGroupId,BreakGlassGroupId,EnableSso,EnableConditionalAccess,EnableMyAppsTiles',
            '11111111-1111-4111-8111-111111111111,Broken Client,oidc_live_t1,broken-co,aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa,bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb,false,false,false',
            '22222222-2222-4222-8222-222222222222,Healthy Client,oidc_live_t2,healthy-co,cccccccc-cccc-4ccc-8ccc-cccccccccccc,dddddddd-dddd-4ddd-8ddd-dddddddddddd,true,true,true'
        ) | Set-Content -Path $csvPath -Encoding UTF8

        $script:readinessCallCount = 0
        if (Get-Command -Name 'Connect-MgGraph' -ErrorAction SilentlyContinue) {
            Mock -ModuleName '23Pass.M365' -CommandName 'Connect-MgGraph' -MockWith { }
        }
        Mock -ModuleName '23Pass.M365' -CommandName 'Test-23PassEntraReadiness' -MockWith {
            $script:readinessCallCount++
            if ($script:readinessCallCount -eq 1) {
                throw 'Simulated Graph 403 Forbidden'
            }
            return [pscustomobject]@{ ReadyForConditionalAccessEam = $true }
        }
        Mock -ModuleName '23Pass.M365' -CommandName 'Enable-23PassEntraEam' -MockWith {
            return [pscustomobject]@{ Action = 'Created'; EamConfigurationId = 'eam-t2' }
        }
        Mock -ModuleName '23Pass.M365' -CommandName 'Enable-23PassEntraSso' -MockWith {
            return [pscustomobject]@{ Action = 'Created'; ClientId = 'sso-t2' }
        }
        Mock -ModuleName '23Pass.M365' -CommandName 'New-23PassMyAppsTile' -MockWith {
            return @([pscustomobject]@{ Product = '23Pass'; Action = 'Created' })
        }
        Mock -ModuleName '23Pass.M365' -CommandName 'New-23PassConditionalAccessPolicy' -MockWith {
            return [pscustomobject]@{ Action = 'Created'; PolicyId = 'ca-t2' }
        }

        $results = Invoke-23PassGdapFleetRollout -CsvPath $csvPath -ReportPath $reportPath -Confirm:$false -WarningAction SilentlyContinue
        $results.Count | Should -Be 2

        $failed = $results | Where-Object { $_.TenantId -eq '11111111-1111-4111-8111-111111111111' }
        $succeeded = $results | Where-Object { $_.TenantId -eq '22222222-2222-4222-8222-222222222222' }

        $failed.Status | Should -Be 'Failed'
        $failed.Error | Should -Match '403'
        $succeeded.Status | Should -Be 'Succeeded'
        $succeeded.EamResult.EamConfigurationId | Should -Be 'eam-t2'
        $succeeded.SsoResult.ClientId | Should -Be 'sso-t2'
        $succeeded.ConditionalAccess.PolicyId | Should -Be 'ca-t2'

        Test-Path -Path $reportPath | Should -BeTrue
        $reportJson = Get-Content -Path $reportPath -Raw | ConvertFrom-Json
        $reportJson.Count | Should -Be 2
    }

    It 'discovers active customer tenants via -DiscoverFromGdap and supports -WhatIf' {
        Mock -ModuleName '23Pass.M365' -CommandName 'Invoke-23PassGraphRequest' -MockWith {
            param($Method, $Uri)
            if ($Method -eq 'GET' -and $Uri -like 'tenantRelationships/delegatedAdminRelationships*') {
                return [pscustomobject]@{
                    value = @(
                        [pscustomobject]@{
                            id       = 'rel-1'
                            customer = [pscustomobject]@{ tenantId = '33333333-3333-4333-8333-333333333333'; displayName = 'Northwind Traders' }
                        },
                        [pscustomobject]@{
                            id       = 'rel-2'
                            customer = [pscustomobject]@{ tenantId = '44444444-4444-4444-8444-444444444444'; displayName = 'Tailspin Toys' }
                        }
                    )
                }
            }
            throw "Unexpected Graph call: $Method $Uri"
        }

        $results = Invoke-23PassGdapFleetRollout `
            -DiscoverFromGdap `
            -DefaultPass23ClientId 'oidc_live_default' `
            -TenantOverrides @{ '33333333-3333-4333-8333-333333333333' = @{ OrgSlug = 'northwind'; EnableSso = $true } } `
            -WhatIf

        $results.Count | Should -Be 2
        ($results | Select-Object -ExpandProperty TenantName) | Should -Contain 'Northwind Traders'
        ($results | Select-Object -ExpandProperty TenantName) | Should -Contain 'Tailspin Toys'
        ($results | Where-Object { $_.Status -eq 'WhatIf' }).Count | Should -Be 2
    }
}
