# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `23Pass.M365` or any template in this repository, please report it privately:

- **Email**: security@23step.com
- **Security Advisory**: Use GitHub's private vulnerability reporting on `23Step/23pass-m365`

## Security Safeguards Built Into This Toolkit

- **Zero static secrets**: `Enable-23PassEntraSso` provisions Workload Identity Federation (OIDC) or SAML 2.0 with zero Microsoft Graph API permissions.
- **Anti-lockout Conditional Access guardrails**: `New-23PassConditionalAccessPolicy` defaults to `enabledForReportingButNotEnforced` and rejects `enabled` policies without break-glass exclusions unless explicitly overridden.
- **Full `-WhatIf` dry-run support**: All mutating cmdlets implement `SupportsShouldProcess` so MSPs can audit every Microsoft Graph change before applying across client fleets.
