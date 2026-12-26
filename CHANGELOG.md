# Changelog

All notable changes to `23pass-m365` will be documented in this file.

## [Unreleased]

### Added

- Expanded Pester 5 unit tests covering idempotent EAM `PATCH` updates, missing Entra ID P1 readiness blockers, `Remove-23PassEntraIntegration -IncludeEamAppRegistration`, and `Invoke-23PassGdapFleetRollout` (CSV `-WhatIf`, per-tenant failure isolation, JSON report output, and `-DiscoverFromGdap`).
- Live Microsoft Entra ID P1 sandbox Pester 5 E2E suite (`e2e/23Pass.M365.E2E.Tests.ps1`) and secretless GitHub Actions OIDC nightly workflow (`.github/workflows/e2e-entra.yml`) with post-run Microsoft Graph orphan verification.
- Secretless Entra OIDC E2E setup documentation in `docs/e2e-testing.md`.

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
