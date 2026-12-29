# 23Pass Microsoft 365 & Entra ID Toolkit (`23Pass.M365`)

[![CI](https://github.com/23Step/23pass-m365/actions/workflows/ci.yml/badge.svg)](https://github.com/23Step/23pass-m365/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Official **PowerShell module**, **Microsoft GDAP multi-tenant rollout toolkit**, and **CIPP / Conditional Access JSON templates** for deploying **23Pass**, **23Verify**, and **23Vault** across Microsoft 365 and Microsoft Entra ID tenants.

For teams managing Microsoft Entra ID with **Terraform or OpenTofu**, see our official registry module: **[`23Step/terraform-azuread-23pass`](https://github.com/23Step/terraform-azuread-23pass)**.

## What's Included

### PowerShell Module (`powershell/23Pass.M365`)

Every mutating cmdlet is idempotent and supports `-WhatIf` and `-Confirm`:

| Cmdlet | Purpose |
| --- | --- |
| `Test-23PassEntraReadiness` | Read-only QBR pre-flight audit checking Entra P1/P2 licenses, Security Defaults conflicts, existing EAM configs, and Conditional Access break-glass exclusions (`Object`, `Json`, or `Markdown`) |
| `Enable-23PassEntraEam` | Provisions 23Pass as a Microsoft Entra ID **External Authentication Method (EAM)** via Microsoft Graph `v1.0`, creates/reuses the Entra App Registration + Service Principal + optional admin consent, and outputs `EntraTenantId` and `EntraAppId` for 23Pass pinning |
| `Enable-23PassEntraSso` | Provisions a single-tenant Entra Enterprise App with **zero Microsoft Graph permissions**, secretless **Workload Identity Federation (OIDC)** or **SAML 2.0**, and all **15 App Roles** (`23Pass`, `23Verify`, `23Vault`, `23AML`) |
| `New-23PassConditionalAccessPolicy` | Creates break-glass-safe Conditional Access MFA policies (defaults to **Report-Only** and blocks `enabled` without break-glass exclusions) |
| `New-23PassMyAppsTile` | Adds one-click **23Pass**, **23Verify**, and **23Vault** tiles to **Microsoft 365 App Launcher** & **Entra My Apps** (`myapplications.microsoft.com`) |
| `Invoke-23PassGdapFleetRollout` | Loops through a CSV client manifest or active **GDAP** `delegatedAdminRelationships` with per-tenant error isolation, JSON reporting, and `-WhatIf` dry-runs |
| `Remove-23PassEntraIntegration` | Clean rollback of EAM policies, Conditional Access policies, SSO apps, and My Apps tiles |

### Ready-to-Import JSON Templates

- [`templates/conditional-access/require-mfa-office365-23pass-eam.json`](templates/conditional-access/require-mfa-office365-23pass-eam.json) — Office 365 MFA policy (Report-Only default, EAM-compatible `mfa` grant control)
- [`templates/conditional-access/require-mfa-admins-23pass-eam.json`](templates/conditional-access/require-mfa-admins-23pass-eam.json) — Privileged admin roles MFA policy (4-hour sign-in frequency, Report-Only default)
- [`templates/cipp/cipp-ca-23pass-m365-mfa.json`](templates/cipp/cipp-ca-23pass-m365-mfa.json) — CIPP-ready Conditional Access template with `%BreakGlassGroup%` token
- [`templates/cipp/gdap-tenants.sample.csv`](templates/cipp/gdap-tenants.sample.csv) — Multi-tenant MSP rollout CSV template

## Quick Start

### Prerequisites

```powershell
Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
```

### 1. Import the Module & Run a Read-Only QBR Readiness Check

```powershell
Import-Module ./powershell/23Pass.M365/23Pass.M365.psd1

Connect-MgGraph -Scopes @(
  'Application.ReadWrite.All',
  'DelegatedPermissionGrant.ReadWrite.All',
  'Policy.Read.All',
  'Policy.ReadWrite.AuthenticationMethod',
  'Policy.ReadWrite.ConditionalAccess',
  'Organization.Read.All'
)

Test-23PassEntraReadiness -OutputFormat Markdown
```

### 2. Enable 23Pass External MFA (Entra EAM)

```powershell
$eam = Enable-23PassEntraEam `
  -Pass23ClientId 'oidc_live_your_client_id' `
  -IncludeGroupId '<pilot-group-object-id>' `
  -ExcludeGroupId '<break-glass-group-object-id>'

# Paste these two GUIDs into 23Pass Dashboard -> OIDC 3FA Provider -> Microsoft Entra ID client
$eam | Select-Object EntraTenantId, EntraAppId, EamConfigurationId, State
```

### 3. Enable Secretless Enterprise SSO (23Pass + 23Verify + 23Vault) & My Apps Tiles

```powershell
Enable-23PassEntraSso `
  -OrgSlug 'acme-au' `
  -WorkloadIdentitySubject '<23pass-wif-subject>'

New-23PassMyAppsTile -Products @('23Pass', '23Verify', '23Vault') -OrgSlug 'acme-au'
```

### 4. Deploy Report-Only Conditional Access

```powershell
New-23PassConditionalAccessPolicy `
  -IncludeGroupId '<pilot-group-object-id>' `
  -ExcludeGroupId '<break-glass-group-object-id>' `
  -SignInFrequencyHours 12
```

### 5. Multi-Tenant MSP GDAP Rollout

See [`docs/cipp-gdap-guide.md`](docs/cipp-gdap-guide.md) for the complete MSP GDAP and CIPP rollout playbook.

```powershell
Invoke-23PassGdapFleetRollout -CsvPath ./clients.csv -ReportPath ./rollout-report.json -WhatIf
```

## Testing

- **Unit tests (zero credentials):** `Invoke-Pester ./tests` runs mocked Pester 5 contract tests covering all 7 cmdlets (including GDAP fleet error isolation and `-WhatIf` safety).
- **Live Entra ID sandbox E2E:** See [`docs/e2e-testing.md`](docs/e2e-testing.md) for configuring secretless GitHub Actions OIDC against a disposable Entra ID P1 sandbox tenant (`e2e/23Pass.M365.E2E.Tests.ps1`).

## Security & License

- See [SECURITY.md](SECURITY.md) for responsible disclosure.
- Licensed under the [MIT License](LICENSE).
