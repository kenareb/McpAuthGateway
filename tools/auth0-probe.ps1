<#
Spike 0 / Auth0: prüft Metadaten, Resource Parameter Compatibility Profile, Claims und Custom Token Exchange.
Läuft lokal; Anmeldung per Authorization Code + PKCE im Browser. Tokens und Secrets werden nie ausgegeben.

Pflicht-Umgebungsvariablen:
  AUTH0_DOMAIN              z. B. mytenant.eu.auth0.com
  AUTH0_CLIENT_ID           Native/SPA-App (PKCE), Callback http://localhost:8765/callback
  AUTH0_AUDIENCE            API-Identifier = CanonicalUri des Gateways
Optional (Custom Token Exchange):
  AUTH0_GATEWAY_CLIENT_ID, AUTH0_GATEWAY_CLIENT_SECRET   M2M-/Regular-App des Gateways
  AUTH0_CTE_SUBJECT_TOKEN_TYPE                           im CTE-Profil hinterlegter subject_token_type
  AUTH0_DOWNSTREAM_AUDIENCE                              API-Identifier der Downstream-API
  AUTH0_DOWNSTREAM_SCOPE                                 z. B. odata.read
#>
param(
    [int]$Port = 8765,
    [string]$Scope = 'openid profile',
    [string]$OutFile = (Join-Path $PSScriptRoot 'out\auth0-findings.json')
)
$ErrorActionPreference = 'Stop'

foreach ($v in 'AUTH0_DOMAIN', 'AUTH0_CLIENT_ID', 'AUTH0_AUDIENCE') {
    if (-not [Environment]::GetEnvironmentVariable($v)) { throw "Umgebungsvariable $v fehlt." }
}
$domain = $env:AUTH0_DOMAIN.TrimEnd('/') -replace '^https?://', ''
$base = "https://$domain"
$redirect = "http://localhost:$Port/callback"
$findings = [ordered]@{ date = (Get-Date).ToString('s'); domain = $domain; audience = $env:AUTH0_AUDIENCE }

function ConvertTo-B64Url([byte[]]$b) { [Convert]::ToBase64String($b).TrimEnd('=').Replace('+', '-').Replace('/', '_') }
function New-Random([int]$n) { $b = New-Object byte[] $n; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b); ConvertTo-B64Url $b }
function Read-Jwt([string]$t) {
    $parts = $t.Split('.')
    if ($parts.Count -ne 3) { return [pscustomobject]@{ opaque = $true; length = $t.Length } }
    $p = $parts[1].Replace('-', '+').Replace('_', '/')
    switch ($p.Length % 4) { 2 { $p += '==' } 3 { $p += '=' } }
    [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($p)) | ConvertFrom-Json
}
function Select-Claims($c) {
    if ($c.opaque) { return $c }
    $o = [ordered]@{}
    foreach ($n in 'iss', 'sub', 'aud', 'azp', 'client_id', 'scope', 'permissions', 'act', 'gty', 'exp', 'iat') {
        if ($c.PSObject.Properties[$n]) { $o[$n] = $c.$n }
    }
    $ns = $c.PSObject.Properties | Where-Object { $_.Name -match '://|/' }
    if ($ns) { $o['namespaced'] = [ordered]@{}; $ns | ForEach-Object { $o['namespaced'][$_.Name] = $_.Value } }
    $o['all_claim_names'] = @($c.PSObject.Properties.Name)
    $o
}
function Get-ErrorBody($e) {
    if ($e.ErrorDetails -and $e.ErrorDetails.Message) { return $e.ErrorDetails.Message }
    try { (New-Object IO.StreamReader($e.Exception.Response.GetResponseStream())).ReadToEnd() } catch { $e.Exception.Message }
}

# 1) Metadaten
$oidc = Invoke-RestMethod "$base/.well-known/openid-configuration"
$asMeta = $null
try { $asMeta = Invoke-RestMethod "$base/.well-known/oauth-authorization-server" } catch { }
$m = if ($asMeta) { $asMeta } else { $oidc }
$findings.metadata = [ordered]@{
    issuer                                    = $oidc.issuer
    oauth_authorization_server_doc            = [bool]$asMeta
    grant_types_supported                     = $m.grant_types_supported
    token_exchange_advertised                 = [bool]($m.grant_types_supported -contains 'urn:ietf:params:oauth:grant-type:token-exchange')
    code_challenge_methods_supported          = $m.code_challenge_methods_supported
    authorization_response_iss_parameter_supported = $m.authorization_response_iss_parameter_supported
    registration_endpoint                     = $m.registration_endpoint
    client_id_metadata_document_supported     = $m.client_id_metadata_document_supported
}
Write-Output '--- Metadaten'; $findings.metadata | ConvertTo-Json -Depth 5

# 2) Authorization Code + PKCE, einmal mit resource, einmal mit audience
function Invoke-Login([hashtable]$extra, [string]$label) {
    $verifier = New-Random 32
    $challenge = ConvertTo-B64Url ([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::ASCII.GetBytes($verifier)))
    $state = New-Random 16
    $q = @{ response_type = 'code'; client_id = $env:AUTH0_CLIENT_ID; redirect_uri = $redirect; scope = $Scope
            code_challenge = $challenge; code_challenge_method = 'S256'; state = $state } + $extra
    $qs = ($q.GetEnumerator() | ForEach-Object { "$($_.Key)=$([Uri]::EscapeDataString($_.Value))" }) -join '&'

    $listener = New-Object Net.HttpListener
    $listener.Prefixes.Add("http://localhost:$Port/")
    $listener.Start()
    try {
        Write-Host "--- [$label] Browser öffnet sich, bitte mit einem Testnutzer anmelden ..."
        Start-Process "$base/authorize?$qs"
        $task = $listener.GetContextAsync()
        if (-not $task.Wait([TimeSpan]::FromMinutes(5))) { throw 'Timeout beim Warten auf den Callback.' }
        $ctx = $task.Result
        $params = [Web.HttpUtility]::ParseQueryString($ctx.Request.Url.Query)
        $html = [Text.Encoding]::UTF8.GetBytes('<html><body>Fertig, zurück zum Terminal.</body></html>')
        $ctx.Response.ContentType = 'text/html; charset=utf-8'
        $ctx.Response.OutputStream.Write($html, 0, $html.Length); $ctx.Response.Close()
    } finally { $listener.Stop() }

    $r = [ordered]@{ request = $extra.Keys -join ','; iss_in_callback = $params['iss'] }
    if ($params['error']) { $r.error = "$($params['error']): $($params['error_description'])"; return $r }
    if ($params['state'] -ne $state) { throw 'state stimmt nicht.' }

    $body = @{ grant_type = 'authorization_code'; client_id = $env:AUTH0_CLIENT_ID; code = $params['code']
               redirect_uri = $redirect; code_verifier = $verifier } + $extra
    try {
        $tok = Invoke-RestMethod -Method Post "$base/oauth/token" -Body $body
        $r.access_token_claims = Select-Claims (Read-Jwt $tok.access_token)
        $r.token_type = $tok.token_type
        $script:lastAccessToken = $tok.access_token
    } catch { $r.error = Get-ErrorBody $_ }
    $r
}

Add-Type -AssemblyName System.Web
$script:lastAccessToken = $null
$findings.login_resource = Invoke-Login @{ resource = $env:AUTH0_AUDIENCE } 'resource (RFC 8707)'
$resourceToken = $script:lastAccessToken
Write-Output ($findings.login_resource | ConvertTo-Json -Depth 6)
$findings.login_audience = Invoke-Login @{ audience = $env:AUTH0_AUDIENCE } 'audience (klassisch)'
$audienceToken = $script:lastAccessToken
Write-Output ($findings.login_audience | ConvertTo-Json -Depth 6)

# 3) Custom Token Exchange
$subjectToken = if ($resourceToken) { $resourceToken } else { $audienceToken }
if ($env:AUTH0_GATEWAY_CLIENT_ID -and $env:AUTH0_GATEWAY_CLIENT_SECRET -and $subjectToken) {
    $types = @('urn:ietf:params:oauth:token-type:access_token')
    if ($env:AUTH0_CTE_SUBJECT_TOKEN_TYPE) { $types = @($env:AUTH0_CTE_SUBJECT_TOKEN_TYPE) + $types }
    $findings.token_exchange = @()
    foreach ($t in $types) {
        $b = @{ grant_type = 'urn:ietf:params:oauth:grant-type:token-exchange'
                client_id = $env:AUTH0_GATEWAY_CLIENT_ID; client_secret = $env:AUTH0_GATEWAY_CLIENT_SECRET
                subject_token = $subjectToken; subject_token_type = $t }
        if ($env:AUTH0_DOWNSTREAM_AUDIENCE) { $b.audience = $env:AUTH0_DOWNSTREAM_AUDIENCE }
        if ($env:AUTH0_DOWNSTREAM_SCOPE) { $b.scope = $env:AUTH0_DOWNSTREAM_SCOPE }
        $x = [ordered]@{ subject_token_type = $t }
        try { $x.claims = Select-Claims (Read-Jwt (Invoke-RestMethod -Method Post "$base/oauth/token" -Body $b).access_token) }
        catch { $x.error = Get-ErrorBody $_ }
        $findings.token_exchange += $x
    }
    Write-Output '--- Token Exchange'; $findings.token_exchange | ConvertTo-Json -Depth 6
} else {
    $findings.token_exchange = 'übersprungen (AUTH0_GATEWAY_CLIENT_ID/SECRET nicht gesetzt oder kein Token)'
    Write-Output "--- Token Exchange: $($findings.token_exchange)"
}

New-Item -ItemType Directory -Force (Split-Path $OutFile) | Out-Null
$findings | ConvertTo-Json -Depth 8 | Out-File -Encoding utf8 $OutFile
Write-Output "Ergebnis (ohne Tokens): $OutFile"
