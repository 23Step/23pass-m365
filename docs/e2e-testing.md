# End-to-End (E2E) Testing & Secretless GitHub OIDC Setup

This repository runs two layers of automated testing:

1. **Tier 1 - Zero-Credential Unit & Template Tests (`.github/workflows/ci.yml`):**
   - Runs on every pull request and push using `PSScriptAnalyzer`, mocked Pester 5 unit tests (`tests/23Pass.M365.Tests.ps1`), and `jq` validation of Conditional Access / CIPP JSON templates.
2. **Tier 2 - Live Microsoft Entra ID Sandbox E2E (`.github/workflows/e2e-entra.yml`):**
   - Runs nightly (`06:30 UTC`), on `main` pushes, on `v*` release tags, and on manual `workflow_dispatch`.
   - Authenticates to a **disposable Microsoft Entra ID P1 sandbox tenant** using **secretless GitHub Actions OIDC** (`azure/login@v2` -> Microsoft Graph access token -> `Connect-MgGraph -AccessToken`). Zero static client secrets are stored in GitHub.
   - Runs `e2e/23Pass.M365.E2E.Tests.ps1` end-to-end (`Test-23PassEntraReadiness` -> `Enable-23PassEntraEam` create & idempotent update -> `Enable-23PassEntraSso` with live Graph verification -> `New-23PassMyAppsTile` -> `New-23PassConditionalAccessPolicy` Report-Only -> `Remove-23PassEntraIntegration -IncludeEamAppRegistration`) plus a post-run Graph safety sweeper.

## Prerequisites

- A dedicated, non-production **Microsoft Entra ID sandbox tenant** with at least **1 Microsoft Entra ID P1 (or P2 / M365 Business Premium / E3 / E5)** license.
- You can share the exact same `github-e2e-23pass` App Registration with `23Step/terraform-azuread-23pass` by adding a second Federated Identity Credential.

## One-Time Setup (Zero Static Secrets)

### 1. Create (or Reuse) the Sandbox App Registration in Microsoft Entra ID

In the **sandbox** Entra admin center (`https://entra.microsoft.com`) -> **Identity -> Applications -> App registrations -> New registration**:

- **Name:** `github-e2e-23pass`
- **Supported account types:** *Accounts in this organizational directory only (Single tenant)*
- Record:
  - **Directory (tenant) ID** -> `ENTRA_E2E_TENANT_ID`
  - **Application (client) ID** -> `ENTRA_E2E_CLIENT_ID`

### 2. Add the GitHub Actions OIDC Federated Identity Credential

On `github-e2e-23pass` -> **Certificates & secrets -> Federated credentials -> Add credential**:

- **Federated credential scenario:** *GitHub Actions deploying Azure resources*
- **Organization:** `23Step`
- **Repository:** `23pass-m365`
- **Entity type:** `Environment`
- **GitHub environment name:** `e2e-entra`
- **Name:** `github-23pass-m365-e2e`

> **Note (GitHub immutable OIDC subjects):** Repositories created after July 15, 2026 emit immutable OIDC subjects with numeric owner and repository IDs (`repo:<org>@<owner_id>/<repo>@<repo_id>:environment:e2e-entra`). If Azure OIDC returns `AADSTS700213`, use the exact subject printed in the GitHub Actions log (or look up `owner.id` and `id` via `gh api repos/<org>/<repo>`).

### 3. Grant Sandbox Microsoft Graph Application Permissions

On `github-e2e-23pass` -> **API permissions -> Add a permission -> Microsoft Graph -> Application permissions**:

- `Application.ReadWrite.All`
- `DelegatedPermissionGrant.ReadWrite.All`
- `Group.ReadWrite.All`
- `Organization.Read.All`
- `Policy.Read.All`
- `Policy.ReadWrite.AuthenticationMethod`
- `Policy.ReadWrite.ConditionalAccess`

Click **Grant admin consent for \<Sandbox Tenant\>**.

### 4. Configure the GitHub Environment (`e2e-entra`)

In GitHub -> **Settings -> Environments -> New environment**:

1. Name it **`e2e-entra`**.
2. Restrict **Deployment branches and tags** to `main` and `v*` (prevents untrusted fork PRs from requesting sandbox tokens).
3. Add **Environment variables** (non-secret GUIDs):
   - `ENTRA_E2E_TENANT_ID` = `<your-sandbox-tenant-guid>`
   - `ENTRA_E2E_CLIENT_ID` = `<your-sandbox-app-client-guid>`
4. *(Optional)* Override the discovery endpoint for staging tests:
   - `ENTRA_E2E_DISCOVERY_URL` = `https://auth.dev.23pass.com/.well-known/openid-configuration`
   - `ENTRA_E2E_PASS23_CLIENT_ID` = `<staging-oidc-client-id>`

### 5. Trigger Your First Live Run

Go to **Actions -> Live Entra ID Sandbox E2E -> Run workflow** to validate all PowerShell cmdlets live against Microsoft Graph.
