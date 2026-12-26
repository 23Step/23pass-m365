@{
    RootModule        = '23Pass.M365.psm1'
    ModuleVersion     = '1.0.1'
    GUID              = '6d8b4f3a-9c21-4e77-b42a-2357e90a1001'
    Author            = '23Step Pty Ltd'
    CompanyName       = '23Step Pty Ltd'
    Copyright         = '(c) 2026 23Step Pty Ltd. All rights reserved.'
    Description       = 'Microsoft Entra ID and Microsoft 365 deployment toolkit for 23Pass, 23Verify, and 23Vault - supports Entra External Authentication Methods (EAM) 3FA/4FA, secretless Enterprise SSO (OIDC WIF / SAML), break-glass-safe Conditional Access, Entra My Apps tiles, GDAP multi-tenant MSP fleet rollouts, and QBR readiness audits.'
    PowerShellVersion = '5.1'
    CompatiblePSEditions = @('Desktop', 'Core')

    FunctionsToExport = @(
        'Enable-23PassEntraEam',
        'Enable-23PassEntraSso',
        'New-23PassConditionalAccessPolicy',
        'New-23PassMyAppsTile',
        'Invoke-23PassGdapFleetRollout',
        'Test-23PassEntraReadiness',
        'Remove-23PassEntraIntegration'
    )
    CmdletsToExport   = @()
    VariablesToExport = @()
    AliasesToExport   = @()

    PrivateData = @{
        PSData = @{
            Tags       = @('23Pass', '23Verify', '23Vault', 'EntraID', 'Microsoft365', 'M365', 'EAM', 'MFA', 'SSO', 'ConditionalAccess', 'GDAP', 'CIPP', 'MSP')
            LicenseUri = 'https://github.com/23Step/23pass-m365/blob/main/LICENSE'
            ProjectUri = 'https://github.com/23Step/23pass-m365'
            ReleaseNotes = 'v1.0.1: Fixed Microsoft Graph v1.0 authenticationMethodsPolicy listing, added Entra replication retry-with-backoff, made rollback deletes idempotent on 404, expanded Pester 5 unit tests, and added secretless live Entra OIDC E2E tests.'
        }
    }
}
