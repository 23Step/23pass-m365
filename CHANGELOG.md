# Changelog

All notable changes to `23pass-m365` will be documented in this file.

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
