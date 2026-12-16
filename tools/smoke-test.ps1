<#
.SYNOPSIS
  End-to-end smoke test of the Docker Compose stack: signs in a demo user at Keycloak (password grant of the public
  mcp-client by default), lists the visible tools and calls one. Tokens and passwords are never printed.

.EXAMPLE
  docker compose -f docker/docker-compose.yml up -d --build
  ./tools/smoke-test.ps1 -User bob
  ./tools/smoke-test.ps1 -User carol -Tool articles_query -Arguments '{"select":"ProductName,UnitPrice"}'

.EXAMPLE
  # The protected instance (Compose profile "protected") has its own client and audience.
  ./tools/smoke-test.ps1 -User dave -Gateway http://localhost:8089/mcp -Client mcp-client-protected -Tool employees_query -Arguments '{"select":"LastName,Country"}'
#>
param(
    [ValidateSet('alice', 'bob', 'carol', 'dave')] [string] $User = 'bob',
    [string] $Tool = 'articles_query',
    [string] $Arguments = '{"top":3}',
    [string] $Gateway = 'http://localhost:8080/mcp',
    [string] $Client = 'mcp-client',
    [string] $TokenEndpoint = 'http://localhost:8180/realms/mcp/protocol/openid-connect/token',
    # Defaults to MCPGW_DEMO_PASSWORD from docker/.env.
    [securestring] $Password
)

$ErrorActionPreference = 'Stop'

if (-not $Password) {
    $envFile = Join-Path $PSScriptRoot '../docker/.env'
    $line = [IO.File]::ReadAllLines($envFile) | Where-Object { $_ -match '^MCPGW_DEMO_PASSWORD=' } | Select-Object -First 1
    if (-not $line) { throw 'MCPGW_DEMO_PASSWORD not found in docker/.env; pass -Password.' }
    $plain = $line.Substring('MCPGW_DEMO_PASSWORD='.Length)
} else {
    $plain = [Net.NetworkCredential]::new('', $Password).Password
}

$token = (Invoke-RestMethod -Method Post -Uri $TokenEndpoint -Body @{
        grant_type = 'password'; client_id = $Client; username = $User; password = $plain; scope = 'openid mcp:tools'
    }).access_token
$plain = $null

$headers = @{ Authorization = "Bearer $token"; Accept = 'application/json, text/event-stream' }
$script:id = 0

function Invoke-Mcp([string] $method, [hashtable] $params) {
    $script:id++
    $body = @{ jsonrpc = '2.0'; id = $script:id; method = $method; params = $params } | ConvertTo-Json -Depth 10 -Compress
    $response = Invoke-WebRequest -Method Post -Uri $Gateway -Headers $headers -ContentType 'application/json' -Body $body -UseBasicParsing
    $text = [Text.Encoding]::UTF8.GetString($response.RawContentStream.ToArray())
    # Streamable HTTP may answer as JSON or as a single server-sent event.
    $json = if ($text.TrimStart().StartsWith('{')) { $text } else { ($text -split "`n" | Where-Object { $_ -like 'data:*' } | Select-Object -Last 1).Substring(5) }
    ($json | ConvertFrom-Json).result
}

Write-Output "Unauthenticated request:"
try {
    Invoke-WebRequest -Method Post -Uri $Gateway -ContentType 'application/json' -Body '{}' -UseBasicParsing | Out-Null
} catch {
    $r = $_.Exception.Response
    # PowerShell 7 returns an HttpResponseMessage, Windows PowerShell 5.1 an HttpWebResponse.
    $challenge = if ($r -is [System.Net.Http.HttpResponseMessage]) { $r.Headers.WwwAuthenticate -join ', ' } else { $r.Headers['WWW-Authenticate'] }
    Write-Output ("  HTTP {0}, WWW-Authenticate: {1}" -f [int]$r.StatusCode, $challenge)
}

Invoke-Mcp 'initialize' @{ protocolVersion = '2025-11-25'; capabilities = @{}; clientInfo = @{ name = 'smoke-test'; version = '1.0' } } | Out-Null

$tools = (Invoke-Mcp 'tools/list' @{}).tools.name
Write-Output "Tools visible to ${User}: $($tools -join ', ')"

$result = Invoke-Mcp 'tools/call' @{ name = $Tool; arguments = ($Arguments | ConvertFrom-Json) }
Write-Output ("{0} -> isError={1}" -f $Tool, [bool]$result.isError)
Write-Output ($result.content | Where-Object type -EQ 'text' | ForEach-Object text)
