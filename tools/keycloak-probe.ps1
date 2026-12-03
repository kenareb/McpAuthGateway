param(
    [string]$Image = 'quay.io/keycloak/keycloak:26.4',
    [string]$Gateway = 'http://localhost:5199'
)
$ErrorActionPreference = 'Stop'
$kc = 'http://localhost:8080'
function New-Pw { -join ((48..57) + (65..90) + (97..122) | Get-Random -Count 24 | ForEach-Object { [char]$_ }) }
function Read-Jwt([string]$t) {
    $p = $t.Split('.')[1].Replace('-', '+').Replace('_', '/')
    switch ($p.Length % 4) { 2 { $p += '==' } 3 { $p += '=' } }
    [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($p)) | ConvertFrom-Json
}
function Show-Claims($title, $c) {
    Write-Output "--- $title"
    $c | Select-Object iss, sub, aud, azp, scope, realm_access, act, client_id, preferred_username | ConvertTo-Json -Depth 5 -Compress
}

$adminPw = New-Pw
if (docker ps -aq --filter name=^mcp-kc-spike$) { docker rm -f mcp-kc-spike | Out-Null }
docker run -d --name mcp-kc-spike -p 8080:8080 -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e "KC_BOOTSTRAP_ADMIN_PASSWORD=$adminPw" $Image start-dev | Out-Null
$deadline = (Get-Date).AddMinutes(4)
while ($true) {
    try { Invoke-RestMethod "$kc/realms/master" | Out-Null; break } catch { if ((Get-Date) -gt $deadline) { throw 'Keycloak not ready' }; Start-Sleep 3 }
}
Write-Output ("Keycloak " + (docker exec mcp-kc-spike /opt/keycloak/bin/kc.sh --version 2>$null | Select-String '^Keycloak'))

$adm = (Invoke-RestMethod -Method Post "$kc/realms/master/protocol/openid-connect/token" -Body @{ grant_type = 'password'; client_id = 'admin-cli'; username = 'admin'; password = $adminPw }).access_token
$H = @{ Authorization = "Bearer $adm" }
function Kc($method, $path, $body) {
    $req = @{ Method = $method; Uri = "$kc/admin/realms$path"; Headers = $H; ContentType = 'application/json' }
    if ($null -ne $body) { $req.Body = (ConvertTo-Json -InputObject $body -Depth 10) }
    Invoke-RestMethod @req
}

Kc Post '' @{ realm = 'mcp'; enabled = $true } | Out-Null
foreach ($r in 'hr', 'viewer') { Kc Post '/mcp/roles' @{ name = $r } | Out-Null }

# Gateway client: clientId = canonical URI (variant A) and a classic ID (variant B)
foreach ($id in $Gateway, 'mcp-gateway') {
    Kc Post '/mcp/clients' @{ clientId = $id; publicClient = $false; standardFlowEnabled = $false; directAccessGrantsEnabled = $false
        attributes = @{ 'standard.token.exchange.enabled' = 'true' } } | Out-Null
}
Kc Post '/mcp/clients' @{ clientId = 'northwind-api'; publicClient = $false; standardFlowEnabled = $false; bearerOnly = $false } | Out-Null

# Scope mcp:tools: audience = gateway client (A); scope mcp:tools-b: custom audience (URI)
Kc Post '/mcp/client-scopes' @{ name = 'mcp:tools'; protocol = 'openid-connect'; attributes = @{ 'include.in.token.scope' = 'true' }
    protocolMappers = @(
        @{ name = 'aud-gateway-client'; protocol = 'openid-connect'; protocolMapper = 'oidc-audience-mapper'
           config = @{ 'included.client.audience' = $Gateway; 'access.token.claim' = 'true'; 'id.token.claim' = 'false' } }
    ) } | Out-Null
Kc Post '/mcp/client-scopes' @{ name = 'mcp:tools-b'; protocol = 'openid-connect'; attributes = @{ 'include.in.token.scope' = 'true' }
    protocolMappers = @(
        @{ name = 'aud-custom'; protocol = 'openid-connect'; protocolMapper = 'oidc-audience-mapper'
           config = @{ 'included.custom.audience' = $Gateway; 'access.token.claim' = 'true'; 'id.token.claim' = 'false' } }
    ) } | Out-Null
Kc Post '/mcp/client-scopes' @{ name = 'odata.read'; protocol = 'openid-connect'; attributes = @{ 'include.in.token.scope' = 'true' }
    protocolMappers = @(
        @{ name = 'aud-northwind'; protocol = 'openid-connect'; protocolMapper = 'oidc-audience-mapper'
           config = @{ 'included.client.audience' = 'northwind-api'; 'access.token.claim' = 'true'; 'id.token.claim' = 'false' } }
    ) } | Out-Null
$scopes = Kc Get '/mcp/client-scopes'
$sid = @{}; $scopes | ForEach-Object { $sid[$_.name] = $_.id }

# MCP client (probe only: password grant instead of authorization code with PKCE)
Kc Post '/mcp/clients' @{ clientId = 'mcp-client'; publicClient = $true; directAccessGrantsEnabled = $true; standardFlowEnabled = $true; redirectUris = @('http://localhost/*') } | Out-Null
$clients = Kc Get '/mcp/clients'
$cid = @{}; $clients | ForEach-Object { $cid[$_.clientId] = $_.id }
foreach ($s in 'mcp:tools', 'mcp:tools-b') { Kc Put "/mcp/clients/$($cid['mcp-client'])/optional-client-scopes/$($sid[$s])" $null | Out-Null }
foreach ($g in $Gateway, 'mcp-gateway') { Kc Put "/mcp/clients/$($cid[$g])/optional-client-scopes/$($sid['odata.read'])" $null | Out-Null }

$userPw = New-Pw
Kc Post '/mcp/users' @{ username = 'alice'; enabled = $true; email = 'alice@example.test'; emailVerified = $true; firstName = 'Alice'; lastName = 'Test'
    credentials = @(@{ type = 'password'; value = $userPw; temporary = $false }) } | Out-Null
$uid = (Kc Get '/mcp/users?username=alice')[0].id
$role = Kc Get '/mcp/roles/hr'
Kc Post "/mcp/users/$uid/role-mappings/realm" (, $role) | Out-Null

$tokenUrl = "$kc/realms/mcp/protocol/openid-connect/token"
function Get-UserToken($scope, $extra = @{}) {
    $b = @{ grant_type = 'password'; client_id = 'mcp-client'; username = 'alice'; password = $userPw; scope = $scope } + $extra
    (Invoke-RestMethod -Method Post $tokenUrl -Body $b).access_token
}
function Exchange($clientId, $subjectToken) {
    $secret = (Kc Get "/mcp/clients/$($cid[$clientId])/client-secret").value
    try {
        $r = Invoke-RestMethod -Method Post $tokenUrl -Body @{
            grant_type = 'urn:ietf:params:oauth:grant-type:token-exchange'; client_id = $clientId; client_secret = $secret
            subject_token = $subjectToken; subject_token_type = 'urn:ietf:params:oauth:token-type:access_token'
            requested_token_type = 'urn:ietf:params:oauth:token-type:access_token'; audience = 'northwind-api'; scope = 'odata.read' }
        Show-Claims "exchange as $clientId -> OK" (Read-Jwt $r.access_token)
    } catch {
        Write-Output "--- exchange as $clientId -> FAILED: $($_.ErrorDetails.Message)"
    }
}

$tA = Get-UserToken 'openid mcp:tools'
Show-Claims 'user token, scope mcp:tools (client audience = gateway URI)' (Read-Jwt $tA)
$tB = Get-UserToken 'openid mcp:tools-b'
Show-Claims 'user token, scope mcp:tools-b (custom audience)' (Read-Jwt $tB)
try { Show-Claims 'user token, resource parameter (RFC 8707) only' (Read-Jwt (Get-UserToken 'openid' @{ resource = $Gateway })) }
catch { Write-Output "--- resource parameter -> FAILED: $($_.ErrorDetails.Message)" }

Exchange $Gateway $tA
Exchange $Gateway $tB
Exchange 'mcp-gateway' $tA
Exchange 'mcp-gateway' $tB
