function Invoke-23PassGraphRequest {
    <#
    .SYNOPSIS
        Executes a Microsoft Graph REST API request via Invoke-MgGraphRequest with consistent JSON handling
        and optional retry-with-backoff for Microsoft Entra ID eventual consistency after object creation.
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
        [string]$ApiVersion = 'v1.0',

        [Parameter()]
        [ValidateRange(0, 10)]
        [int]$MaxRetries = 0,

        [Parameter()]
        [ValidateRange(1, 30)]
        [int]$RetryDelaySeconds = 2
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

    for ($attempt = 0; $attempt -le $MaxRetries; $attempt++) {
        try {
            return Invoke-MgGraphRequest @requestParams
        } catch {
            $errMsg = $_.Exception.Message
            $detail = if ($null -ne $_.ErrorDetails -and -not [string]::IsNullOrWhiteSpace($_.ErrorDetails.Message)) {
                $_.ErrorDetails.Message
            } else {
                ''
            }
            $isTransient = ($errMsg -match 'BadRequest|NotFound|TooManyRequests|ServiceUnavailable|400|404|429|503')
            if ($attempt -lt $MaxRetries -and $isTransient) {
                $waitSeconds = $RetryDelaySeconds * ($attempt + 1)
                Write-Verbose "Graph $Method $normalizedUri returned transient error (attempt $($attempt + 1)/$($MaxRetries + 1)); retrying in ${waitSeconds}s: $errMsg $detail"
                Start-Sleep -Seconds $waitSeconds
                continue
            }
            if (-not [string]::IsNullOrWhiteSpace($detail)) {
                throw "Microsoft Graph $Method $normalizedUri failed: $errMsg | $detail"
            }
            throw
        }
    }
}

function Get-23PassAuthMethodConfigurations {
    <#
    .SYNOPSIS
        Retrieves all authenticationMethodConfigurations from Microsoft Graph v1.0 /policies/authenticationMethodsPolicy.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param()

    $policy = Invoke-23PassGraphRequest -Method 'GET' -Uri 'policies/authenticationMethodsPolicy'
    if ($null -ne $policy -and $null -ne $policy.PSObject.Properties['authenticationMethodConfigurations'] -and $null -ne $policy.authenticationMethodConfigurations) {
        return [object[]]@($policy.authenticationMethodConfigurations)
    }
    return [object[]]@()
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
