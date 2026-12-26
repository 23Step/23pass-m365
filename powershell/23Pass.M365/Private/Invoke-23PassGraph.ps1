function Invoke-23PassGraphRequest {
    <#
    .SYNOPSIS
        Executes a Microsoft Graph REST API request via Invoke-MgGraphRequest with consistent JSON handling.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('GET', 'POST', 'PATCH', 'PUT', 'DELETE')]
        [string]$Method,

        [Parameter(Mandatory)]
        [string]$Uri,

        [Parameter()]
        [object]$Body,

        [Parameter()]
        [ValidateSet('v1.0', 'beta')]
        [string]$ApiVersion = 'v1.0'
    )

    if (-not (Get-Command -Name 'Invoke-MgGraphRequest' -ErrorAction SilentlyContinue)) {
        throw 'Microsoft.Graph.Authentication module is required. Install it with: Install-Module Microsoft.Graph.Authentication -Scope CurrentUser'
    }

    $normalizedUri = if ($Uri -match '^https://') {
        $Uri
    } else {
        $cleanPath = $Uri.TrimStart('/')
        if ($cleanPath -match '^(v1\.0|beta)/') {
            "https://graph.microsoft.com/$cleanPath"
        } else {
            "https://graph.microsoft.com/$ApiVersion/$cleanPath"
        }
    }

    $requestParams = @{
        Method      = $Method
        Uri         = $normalizedUri
        OutputType  = 'PSObject'
        ErrorAction = 'Stop'
    }

    if ($PSBoundParameters.ContainsKey('Body') -and $null -ne $Body) {
        $requestParams['ContentType'] = 'application/json'
        $requestParams['Body'] = if ($Body -is [string]) {
            $Body
        } else {
            $Body | ConvertTo-Json -Depth 12 -Compress
        }
    }

    return Invoke-MgGraphRequest @requestParams
}

function Get-23PassGraphContextTenantId {
    <#
    .SYNOPSIS
        Returns the active Microsoft Graph PowerShell context TenantId, or retrieves it from /organization.
    #>
    [CmdletBinding()]
    param()

    if (Get-Command -Name 'Get-MgContext' -ErrorAction SilentlyContinue) {
        $ctx = Get-MgContext
        if ($null -ne $ctx -and -not [string]::IsNullOrWhiteSpace($ctx.TenantId)) {
            return $ctx.TenantId
        }
    }

    $orgResponse = Invoke-23PassGraphRequest -Method 'GET' -Uri 'organization?$select=id,displayName'
    if ($null -ne $orgResponse -and $null -ne $orgResponse.value -and $orgResponse.value.Count -gt 0) {
        return $orgResponse.value[0].id
    }

    return $null
}

function ConvertTo-23PassODataString {
    <#
    .SYNOPSIS
        Escapes single quotes for safe OData $filter string literals.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Value
    )

    return $Value.Replace("'", "''")
}
