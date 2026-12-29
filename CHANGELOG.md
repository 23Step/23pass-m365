# Changelog

All notable changes to `23pass-m365` will be documented in this file.

## [1.1.0] - 2026-12-29

### Added

- Expanded `Enable-23PassEntraSso` from 9 to all **15 canonical 23Pass RBAC v2 App Roles** (`23pass-developers`, `23pass-identity-operators`, `23pass-auditors`, `23pass-billing-viewers`, `23pass-aml-admins`, and `23pass-aml-viewers` alongside the existing 9 roles) while preserving existing role GUIDs on idempotent updates.

## [1.0.1] - 2026-12-26

### Added

- Expanded Pester 5 unit tests (17 tests) covering idempotent EAM `PATCH` updates, missing Entra ID P1 readiness blockers, `Remove-23PassEntraIntegration -IncludeEamAppRegistration`, and `Invoke-23PassGdapFleetRollout` (CSV `-WhatIf`, per-tenant failure isolation, JSON report output, and `-DiscoverFromGdap`).
- Live Microsoft Entra ID sandbox Pester 5 E2E suite (`e2e/23Pass.M365.E2E.Tests.ps1`) and secretless GitHub Actions OIDC nightly workflow (`.github/workflows/e2e-entra.yml`) with post-run Microsoft Graph orphan verification.
- Secretless Entra OIDC E2E setup documentation in `docs/e2e-testing.md` and Dependabot configuration.

### Fixed

- Fixed Microsoft Graph `v1.0` External Authentication Method listing to query `GET /policies/authenticationMethodsPolicy` (reading `.authenticationMethodConfigurations`) instead of the invalid collection segment across `Test-23PassEntraReadiness`, `Enable-23PassEntraEam`, and `Remove-23PassEntraIntegration`.
- Added bounded retry-with-backoff in `Invoke-23PassGraphRequest` to handle Microsoft Entra ID directory eventual consistency when creating Service Principals, delegated permission grants, Federated Identity Credentials, and EAM policies immediately after App Registration creation.
- Made `Remove-23PassEntraIntegration` delete calls idempotent when Microsoft Graph returns `404 NotFound` under directory search index lag.

## [1.0.0] - 2026-12-26

### Added

- PowerShell module `23Pass.M365` with 7 exported cmdlets:
  - `Enable-23PassEntraEam`
  - `Enable-23PassEntraSso`
  - `New-23PassConditionalAccessPolicy`
  - `New-23PassMyAppsTile`
  - `Invoke-23PassGdapFleetRollout`
  - `Test-23PassEntraReadiness`
  - `Remove-23PassEntraIntegration`
- Conditional Access JSON templates (`templates/conditional-access/`) and CIPP / GDAP rollout templates (`templates/cipp/`).
- Complete MSP CIPP & GDAP playbook (`docs/cipp-gdap-guide.md`).
- Pester 5 unit test suite and GitHub Actions CI running `PSScriptAnalyzer`, Pester 5, and JSON validation.
