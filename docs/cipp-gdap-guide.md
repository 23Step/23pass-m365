# MSP Playbook: Rolling Out 23Pass, 23Verify & 23Vault via Microsoft GDAP and CIPP

This guide walks Managed Service Providers (MSPs) through deploying **23Pass External Authentication Methods (EAM)**, **secretless Enterprise SSO** (inherited by **23Verify** and **23Vault**), **Entra My Apps tiles**, and **break-glass-safe Conditional Access** across dozens or hundreds of Microsoft 365 client tenants.

## 1. Prerequisites & Least-Privilege GDAP Roles

To run `23Pass.M365` across client tenants via Microsoft GDAP, assign your MSP deployment security group the following least-privilege Entra roles in the GDAP relationship:

| Capability | Minimum Entra Role | Microsoft Graph Permission |
| --- | --- | --- |
| QBR Readiness Audit (`Test-23PassEntraReadiness`) | Global Reader | `Organization.Read.All`, `Policy.Read.All` |
| Entra EAM Policy (`Enable-23PassEntraEam`) | Authentication Policy Administrator | `Policy.ReadWrite.AuthenticationMethod` |
| App Registration & Enterprise App (`Enable-23PassEntraSso`, `New-23PassMyAppsTile`) | Cloud Application Administrator | `Application.ReadWrite.All` |
| Tenant-Wide Admin Consent (EAM `openid`/`profile`) | Privileged Role Administrator | `DelegatedPermissionGrant.ReadWrite.All` |
| Conditional Access (`New-23PassConditionalAccessPolicy`) | Conditional Access Administrator | `Policy.ReadWrite.ConditionalAccess` |

> **Licensing note:** Microsoft Entra External Authentication Methods require **Microsoft Entra ID P1 or P2** (included in **Microsoft 365 Business Premium**, **Microsoft 365 E3/E5**, and **EMS E3/E5**). Run `Test-23PassEntraReadiness` before onboarding each client to confirm licensing and detect Security Defaults conflicts.

## 2. Recommended MSP Rollout Phases

### Phase 0: Pre-Flight Readiness Audit (Read-Only)

```powershell
Connect-MgGraph -TenantId '<client-tenant-guid>' -Scopes 'Organization.Read.All', 'Policy.Read.All'
Test-23PassEntraReadiness -OutputFormat Markdown | Out-File ./client-qbr-readiness.md
```

### Phase 1: Dry-Run with `-WhatIf` Across Pilot Tenants

Prepare a CSV manifest based on [`templates/cipp/gdap-tenants.sample.csv`](../templates/cipp/gdap-tenants.sample.csv) with each client's `TenantId`, `Pass23ClientId`, `PilotGroupId`, and `BreakGlassGroupId`:

```powershell
Import-Module ./powershell/23Pass.M365/23Pass.M365.psd1

Invoke-23PassGdapFleetRollout `
  -CsvPath ./clients-pilot.csv `
  -WhatIf
```

### Phase 2: Execute Rollout & Pin Entra Tenant + App IDs in 23Pass

```powershell
$results = Invoke-23PassGdapFleetRollout `
  -CsvPath ./clients-pilot.csv `
  -ReportPath ./rollout-report.json

$results | ForEach-Object {
  [pscustomobject]@{
    Tenant        = $_.TenantName
    Status        = $_.Status
    EntraTenantId = $_.EamResult.EntraTenantId
    EntraAppId    = $_.EamResult.EntraAppId
    SsoClientId   = $_.SsoResult.ClientId
  }
} | Format-Table -AutoSize
```

For each succeeded tenant, enter `EntraTenantId` and `EntraAppId` in the client's 23Pass workspace (**OIDC 3FA Provider -> Microsoft Entra ID client**). 23Pass then cryptographically pins Microsoft's `id_token_hint` JWTs to that exact tenant & app and enforces 1-to-1 Entra-to-23Pass user binding.

### Phase 3: Deploy Conditional Access via CIPP (or `New-23PassConditionalAccessPolicy`)

1. In **CIPP**, go to **Tenant Administration -> Standards / Conditional Access Templates**.
2. Import [`templates/cipp/cipp-ca-23pass-m365-mfa.json`](../templates/cipp/cipp-ca-23pass-m365-mfa.json).
3. Ensure `%BreakGlassGroup%` maps to your tenant emergency access exclusion group.
4. Keep the policy in **Report-Only** (`enabledForReportingButNotEnforced`) for 7 days and review Entra Sign-In Logs.
5. Switch to **On** (`enabled`) once pilot users confirm 23Pass External MFA prompts succeed cleanly.

> **Important:** Always use **Grant -> Require multifactor authentication** (`builtInControls = ["mfa"]`). Do **not** use Entra built-in Authentication Strength grant controls for External MFA policies, as Microsoft's built-in Authentication Strength policies do not satisfy External Authentication Methods.

## 3. Clean Rollback

Every resource created by this toolkit can be removed cleanly with `-WhatIf` preview:

```powershell
Remove-23PassEntraIntegration `
  -EamDisplayName '23Pass Verified 3FA' `
  -ConditionalAccessDisplayName '23Pass - Require Verified MFA (Entra EAM)' `
  -SsoDisplayName '23Pass (contoso-au)' `
  -MyAppsDisplayName @('23Pass', '23Verify', '23Vault') `
  -IncludeEamAppRegistration `
  -WhatIf
```
